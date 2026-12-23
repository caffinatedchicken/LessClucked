package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestCleanIP(t *testing.T) {
	for in, want := range map[string]string{
		"45.9.148.7": "45.9.148.7/32", "45.9.148.7/24": "45.9.148.0/24", "::ffff:45.9.148.7": "45.9.148.7/32",
		"2a01:4f8::/32": "2a01:4f8::/32",
		"10.0.0.1":      "", "127.0.0.1": "", "192.168.1.0/24": "", "0.0.0.0/0": "", "::/0": "", "45.0.0.0/8": "",
		"224.0.0.1": "", "fe80::1": "", "45.9.148": "", "045.9.148.7": "", "nope": "", "172.0.0.0/10": "",
	} {
		p, why := cleanIP(in)
		if want == "" && why == "" {
			t.Errorf("%s should be rejected, got %s", in, p)
		}
		if want != "" && p.String() != want {
			t.Errorf("%s: got %s (%s), want %s", in, p, why, want)
		}
	}
}

func TestCleanDomain(t *testing.T) {
	for in, ok := range map[string]bool{"Ads.Example.net.": true, "xn--bcher-kva.ch": true, "a_b.example.net": true,
		"com": false, "1.2.3.4": false, "printer.local": false, "bad domain.com": false, "-a.com": false, "a..com": false, "*.a.com": false} {
		if _, why := cleanDomain(in); (why == "") != ok {
			t.Errorf("%s: ok=%v, reason %q", in, !ok, why)
		}
	}
}

func TestHostsSections(t *testing.T) {
	s := &Source{Format: "hosts", List: "privacy-domains", Sections: map[string]string{"bad": "threats-domains", "crypto sites": "skip"}}
	p, err := parse(s, `127.0.0.1	localhost
#<bad>
127.0.0.1 evil.net  # note
#<inner>
127.0.0.1 nested.net
#</inner>
#127.0.0.1 commented.net
#</bad>
127.0.0.1 ads.net
127.0.0.1 evil.net
#<Crypto sites>
0.0.0.0 coin.net
#</crypto sites>
0.0.0.0 last.net
10.1.2.3 hijack.net
`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"evil.net": "threats-domains", "nested.net": "threats-domains", "ads.net": "privacy-domains", "last.net": "privacy-domains"}
	if fmt.Sprint(p.Entries) != fmt.Sprint(want) {
		t.Errorf("got %v", p.Entries)
	}
}

func TestAdblock(t *testing.T) {
	body := `[Adblock Plus 2.0]
! comment
||tracker.net^
||third.net^$third-party
||site.net/ads/banner.js
||only-here.net^$domain=x.com
example.com##.banner
||everything.net^$all
||excepted.net^
@@||excepted.net^$~third-party
`
	p, _ := parse(&Source{Format: "adblock", List: "privacy-domains"}, body)
	if len(p.Entries) != 2 || p.Entries["tracker.net"] == "" || p.Entries["everything.net"] == "" {
		t.Errorf("got %v", p.Entries)
	}
	p, _ = parse(&Source{Format: "adblock", List: "privacy-domains", PageList: "threats-domains"}, body)
	if p.Entries["tracker.net"] != "privacy-domains" || p.Entries["everything.net"] != "threats-domains" {
		t.Errorf("page_list: got %v", p.Entries)
	}
	p, _ = parse(&Source{Format: "adblock", List: "privacy-domains", ThirdParty: true}, body)
	if len(p.Entries) != 3 || p.Entries["third.net"] == "" {
		t.Errorf("third_party: got %v", p.Entries)
	}
}

func TestIPFormats(t *testing.T) {
	for _, c := range []struct{ format, body, want string }{
		{"spamhaus-json", `{"cidr":"45.9.148.0/22","sblid":"SBL1","rir":"ripencc"}` + "\n" + `{"type":"metadata","records":1}`, "45.9.148.0/22"},
		{"dshield", "# c\nStart\tEnd\tNetmask\n45.9.148.0\t45.9.148.255\t24\t397\tNAME\tKN\tx@y.z\n", "45.9.148.0/24"},
		{"plain", "# c\n45.9.148.7 ; note\n", "45.9.148.7/32"},
	} {
		p, err := parse(&Source{Format: c.format, List: "threats-ip"}, c.body)
		if err != nil || len(p.Entries) != 1 || p.Entries[c.want] == "" {
			t.Errorf("%s: %v %v", c.format, p, err)
		}
	}
	if _, err := parse(&Source{Format: "plain", List: "threats-ip"}, "<!DOCTYPE html><p>blocked"); err == nil {
		t.Error("a web page was accepted as a list")
	}
}

func TestCollapse(t *testing.T) {
	var in []netip.Prefix
	for _, s := range strings.Fields("1.2.3.4/32 1.2.3.0/24 1.2.4.0/24 1.2.3.128/25 2a00::/32 2a00::1/128") {
		in = append(in, netip.MustParsePrefix(s))
	}
	if got := fmt.Sprint(collapse(in)); got != "[1.2.3.0/24 1.2.4.0/24 2a00::/32]" {
		t.Error(got)
	}
}

// harness runs the real commands against a local server.
type harness struct {
	t    *testing.T
	dir  string
	srv  *httptest.Server
	body map[string]string
	code int
	hits int
	now  time.Time
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, dir: t.TempDir(), body: map[string]string{}, now: time.Unix(1_800_000_000, 0)}
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits++
		if h.code != 0 {
			w.WriteHeader(h.code)
			return
		}
		b := h.body[r.URL.Path]
		tag := `"` + hash(b)[:8] + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(304)
			return
		}
		fmt.Fprint(w, b)
	}))
	t.Cleanup(h.srv.Close)
	h.file("allowlist.txt", "8.8.8.8\ngood.net\n*.safe.net\n")
	return h
}

func (h *harness) file(name, body string) {
	if err := os.WriteFile(filepath.Join(h.dir, name), []byte(strings.ReplaceAll(body, "SRV", h.srv.URL)), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) run(args ...string) (string, error) {
	var out bytes.Buffer
	full := append([]string{args[0], "--config", h.dir + "/sources.yaml", "--allowlist", h.dir + "/allowlist.txt", "--db", h.dir + "/t.db"}, args[1:]...)
	err := run(context.Background(), full, &out, &Fetcher{Client: h.srv.Client()}, h.now)
	return out.String(), err
}

func (h *harness) must(args ...string) string {
	h.t.Helper()
	out, err := h.run(args...)
	if err != nil {
		h.t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return out
}

func (h *harness) read(p string) string {
	b, _ := os.ReadFile(filepath.Join(h.dir, p))
	return string(b)
}

func hosts(n int, tag string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "0.0.0.0 %s%d.net\n", tag, i)
	}
	return b.String()
}

const twoLicences = `sources:
  - {name: a, url: SRV/a, format: hosts, list: privacy-domains, publish: true, license: NC, license_group: noncommercial, attribution: A}
  - {name: b, url: SRV/b, format: hosts, list: privacy-domains, publish: true, license: SA, license_group: sharealike, attribution: B}
  - {name: secret, url: SRV/s, format: plain, list: threats-ip, publish: false}
`

func TestPublicNeverLeaks(t *testing.T) {
	h := newHarness(t)
	h.file("sources.yaml", twoLicences)
	h.body["/a"] = "0.0.0.0 only-a.net good.net x.safe.net\n"
	h.body["/b"] = "0.0.0.0 only-b.net\n"
	h.body["/s"] = "45.9.148.7\n8.8.8.0/24\n"
	h.must("update")
	h.must("build", "--out", h.dir+"/local")
	if s := h.read("local/privacy-domains.txt"); !strings.Contains(s, "only-a.net") || !strings.Contains(s, "only-b.net") ||
		strings.Contains(s, "good.net") || strings.Contains(s, "x.safe.net") {
		t.Errorf("local list wrong:\n%s", s)
	}
	if s := h.read("local/threats-ip.txt"); !strings.Contains(s, "45.9.148.7") || strings.Contains(s, "8.8.8.0") {
		t.Errorf("ip list wrong:\n%s", s)
	}
	if out := h.must("why", "45.9.148.7"); !strings.Contains(out, "secret") {
		t.Error(out)
	}

	h.must("update", "--public")
	h.must("build", "--public", "--out", h.dir+"/pub")
	files, _ := os.ReadDir(h.dir + "/pub")
	for _, f := range files {
		s := h.read("pub/" + f.Name())
		if strings.Contains(s, "45.9.148.7") || strings.Contains(s, "secret") {
			t.Errorf("%s leaks a local-only source", f.Name())
		}
		if strings.Contains(s, "only-a.net") && strings.Contains(s, "only-b.net") {
			t.Errorf("%s mixes licences", f.Name())
		}
	}
	// The pattern uBlock Origin uses to read a list's header.
	for f, want := range map[string]string{"pub/privacy-domains.noncommercial.txt": "24 hours", "pub/privacy-domains.sharealike.hosts": "24 hours"} {
		m := regexp.MustCompile(`(?im)^(?:! *|# +)Expires: *(.+)$`).FindStringSubmatch(h.read(f))
		if m == nil || m[1] != want {
			t.Errorf("%s: no Expires for ad blockers: %v", f, m)
		}
	}
	if expires("threats-domains") != "6 hours" {
		t.Error("threats should be fetched often")
	}
	if strings.Contains(h.read("t.db"), "45.9.148.7") {
		t.Error("the public database still holds local-only data")
	}
}

func TestQuarantineAndHistory(t *testing.T) {
	h := newHarness(t)
	h.file("sources.yaml", "sources:\n  - {name: a, url: SRV/a, format: hosts, list: threats-domains}\n")
	h.body["/a"] = hosts(100, "x")
	h.must("update")

	if h.must("update"); h.hits != 1 {
		t.Error("the download interval was ignored")
	}
	h.now = h.now.Add(24 * time.Hour)
	if out := h.must("update"); !strings.Contains(out, "unchanged") {
		t.Error("ETag not used: " + out)
	}

	// Empty, tiny and exploding updates must all leave the 100 good entries alone.
	for _, bad := range []string{"", hosts(10, "x"), hosts(500, "x"), "<html>login</html>"} {
		h.body["/a"] = bad
		h.now = h.now.Add(24 * time.Hour)
		if _, err := h.run("update"); err == nil {
			t.Error("bad update passed")
		}
		h.must("build", "--out", h.dir+"/out")
		if n := strings.Count(h.read("out/threats-domains.txt"), ".net\n"); n != 100 {
			t.Errorf("%d entries after a bad update", n)
		}
	}
	h.body["/a"] = hosts(10, "x")
	h.must("update", "--accept", "a")
	if out := h.must("why", "sub.x50.net"); !strings.Contains(out, "removed by the source") {
		t.Error("history lost: " + out)
	}

	h.code = 500
	h.now = h.now.Add(20 * 24 * time.Hour)
	h.run("update")
	if _, err := h.run("build", "--out", h.dir+"/out"); err == nil {
		t.Error("a stale source was still used")
	}
	if !strings.Contains(h.read("out/threats-domains.txt"), "x1.net") {
		t.Error("the old lists were lost")
	}
}

func TestTrial(t *testing.T) {
	h := newHarness(t)
	h.file("sources.yaml", `sources:
  - {name: a, url: SRV/a, format: hosts, list: privacy-domains}
  - {name: other, url: SRV/o, format: hosts, list: privacy-domains, trial: true}
`)
	h.body["/a"] = "0.0.0.0 used.net\n"
	h.body["/o"] = "\ufeff0.0.0.0 compared.net\n"
	h.must("update")
	h.must("build", "--out", h.dir+"/out")
	if strings.Contains(h.read("out/privacy-domains.txt"), "compared.net") {
		t.Error("a source on trial reached a list")
	}
	if out := h.must("why", "compared.net"); !strings.Contains(out, "on trial") {
		t.Error(out)
	}
}

func TestGaps(t *testing.T) {
	h := newHarness(t)
	h.file("sources.yaml", `sources:
  - {name: a, url: SRV/a, format: hosts, list: privacy-domains}
  - {name: other, url: SRV/o, format: hosts, list: privacy-domains, trial: true}
`)
	h.body["/a"] = "0.0.0.0 ads.apple.net\n"
	h.body["/o"] = "0.0.0.0 ads.apple.net eu.ads.apple.net new.apple.net other.org apple.safe.net\n"
	h.must("update")
	// "a" is fully copied by the trial source, and must still count as unique.
	if out := h.must("overlap"); !strings.Contains(out, "other                        5          4   80%") ||
		!strings.Contains(out, "a                            1          1  100%") {
		t.Error(out)
	}
	out := h.must("gaps", "Apple")
	if !strings.Contains(out, "2 already blocked, 1 missing") || !strings.Contains(out, "new.apple.net") ||
		strings.Contains(out, "other.org") || strings.Contains(out, "safe.net") {
		t.Error(out)
	}
}

// Every line in our own list must be valid, unique and explained.
func TestOwnList(t *testing.T) {
	b, err := os.ReadFile("bawk.txt")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(b)) {
		d, why, _ := strings.Cut(line, "#")
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if _, bad := cleanDomain(d); bad != "" || seen[d] || strings.TrimSpace(why) == "" {
			t.Errorf("%q: %s, seen before: %v, reason: %q", d, bad, seen[d], strings.TrimSpace(why))
		}
		seen[d] = true
	}
	if len(seen) == 0 {
		t.Error("empty")
	}
}

func TestAllowlistParents(t *testing.T) {
	h := newHarness(t)
	h.file("allowlist.txt", "update.vendor.net\n*.bank.org\n")
	h.file("sources.yaml", "sources:\n  - {name: a, url: SRV/a, format: hosts, list: threats-domains}\n")
	h.body["/a"] = "0.0.0.0 vendor.net update.vendor.net ads.vendor.net login.bank.org evil.org\n"
	h.must("update")
	out := h.must("build", "--out", h.dir+"/out")
	if !strings.Contains(out, "protected vendor.net from a") {
		t.Error(out)
	}
	if s := h.read("out/threats-domains.txt"); !strings.HasSuffix(s, "\n\nads.vendor.net\nevil.org\n") {
		t.Error(s)
	}
	a, err := loadAllowlist("allowlist.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"xp.apple.com", "mwbsys.com", "wdcp.microsoft.com", "login.mitid.dk"} {
		if !a.hasDomain(d) {
			t.Errorf("%s is not protected", d)
		}
	}
	for _, d := range []string{"ads.google.com", "dao-as.cc", "weather-analytics-events.apple.com", "watson.telemetry.microsoft.com"} {
		if a.hasDomain(d) {
			t.Errorf("%s should not be protected", d)
		}
	}
}

func TestShippedConfig(t *testing.T) {
	if _, err := loadConfig("sources.yaml"); err != nil {
		t.Error(err)
	}
	if _, err := loadAllowlist("allowlist.txt"); err != nil {
		t.Error(err)
	}
	h := newHarness(t)
	h.file("bad.yaml", "sources:\n  - {name: a, url: 'https://x.net', format: plain, list: threats-ip, publish: true}\n")
	if _, err := loadConfig(h.dir + "/bad.yaml"); err == nil {
		t.Error("published without a licence")
	}
}
