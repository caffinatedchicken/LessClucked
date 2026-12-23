package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type SourceInfo struct {
	Name        string `json:"name"`
	Homepage    string `json:"homepage"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	Excluded    string `json:"excluded,omitempty"`
	Entries     int    `json:"entries"`
	LastOK      string `json:"last_good_download,omitempty"`
}

type FileInfo struct {
	Name    string   `json:"name"`
	Entries int      `json:"entries"`
	SHA256  string   `json:"sha256"`
	Sources []string `json:"sources"`
}

// Protected is something a source wanted blocked and the allowlist refused.
type Protected struct {
	Value  string `json:"value"`
	Source string `json:"source"`
}

type Manifest struct {
	Generator   string       `json:"generator"`
	GeneratedAt string       `json:"generated_at"`
	Protected   []Protected  `json:"protected_by_allowlist"`
	Files       []FileInfo   `json:"files"`
	Sources     []SourceInfo `json:"sources"`
}

func stamp(t int64) string {
	if t == 0 {
		return ""
	}
	return time.Unix(t, 0).UTC().Format(time.RFC3339)
}

// collapse sorts ranges and drops those already covered by a larger one.
func collapse(in []netip.Prefix) (out []netip.Prefix) {
	slices.SortFunc(in, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	for _, p := range in {
		if n := len(out); n > 0 && out[n-1].Bits() <= p.Bits() && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return
}

func short(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Shown as the list's name in ad blockers.
var titles = map[string]string{
	"threats-domains.open":          "Scams and phishing",
	"threats-domains.dandelicence":  "Nordic scams",
	"threats-domains.noncommercial": "More threats",
	"privacy-domains.gpl3":          "Ads and tracking",
	"privacy-domains.dandelicence":  "Nordic ads",
	"privacy-domains.noncommercial": "More ads and tracking",
	"telemetry-domains.gpl3":        "Telemetry from devices and apps",
}

func title(key string) string {
	if t := titles[key]; t != "" {
		return "LessClucked - " + t
	}
	return "LessClucked - " + key
}

// expires tells ad blockers how often to fetch a list. Without it, uBlock Origin
// waits seven days, and many scam sites do not live that long.
func expires(list string) string {
	if strings.HasPrefix(list, "threats") {
		return "6 hours"
	}
	return "24 hours"
}

// build writes all lists to dir. In public mode only publish: true sources are
// used, and sources with different licence groups never share a file.
func build(db *Store, cfg *Config, allow *Allowlist, dir string, public bool, now time.Time) (*Manifest, error) {
	m := &Manifest{Protected: []Protected{}, Generator: "LessClucked " + version, GeneratedAt: now.UTC().Format(time.RFC3339)}
	type bucket struct {
		values  map[string]bool
		sources []*Source
	}
	buckets := map[string]*bucket{}
	for i := range cfg.Sources {
		s := &cfg.Sources[i]
		if s.Disabled || (public && !s.Publish) {
			continue
		}
		st, err := db.State(s.Name)
		if err != nil {
			return nil, err
		}
		info := SourceInfo{Name: s.Name, Homepage: s.Homepage, License: s.License, Attribution: s.Attribution,
			Status: st.Status, Message: st.Message, Entries: st.Count, LastOK: stamp(st.LastOK)}
		info.Excluded = tooOld(s, st, now)
		if s.Trial && info.Excluded == "" {
			info.Excluded = "on trial"
		}
		m.Sources = append(m.Sources, info)
		if info.Excluded != "" {
			continue
		}
		rows, err := db.query(`source=? AND active=1`, s.Name)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if isIPList(r.List) {
				p, err := netip.ParsePrefix(r.Value)
				if err != nil {
					return nil, err
				}
				if allow.hasNet(p) {
					m.Protected = append(m.Protected, Protected{r.Value, s.Name})
					continue
				}
			} else if allow.hasDomain(r.Value) {
				m.Protected = append(m.Protected, Protected{r.Value, s.Name})
				continue
			}
			key := r.List
			if public {
				key += "." + s.LicenseGroup
			}
			b := buckets[key]
			if b == nil {
				b = &bucket{values: map[string]bool{}}
				buckets[key] = b
			}
			b.values[r.Value] = true
			if !slices.Contains(b.sources, s) {
				b.sources = append(b.sources, s)
			}
		}
	}
	if len(buckets) == 0 {
		return nil, errors.New("nothing to write; keeping the old lists")
	}

	tmp := dir + ".new"
	if err := os.RemoveAll(tmp); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	var sums strings.Builder
	write := func(name string, body []byte) error {
		fmt.Fprintf(&sums, "%s  %s\n", hash(string(body)), name)
		return os.WriteFile(filepath.Join(tmp, name), body, 0o644)
	}
	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		b := buckets[key]
		var lines []string
		list, _, _ := strings.Cut(key, ".")
		ip := isIPList(list)
		if ip {
			var ps []netip.Prefix
			for v := range b.values {
				ps = append(ps, netip.MustParsePrefix(v))
			}
			for _, p := range collapse(ps) {
				lines = append(lines, short(p))
			}
		} else {
			for v := range b.values {
				lines = append(lines, v)
			}
			slices.Sort(lines)
		}
		var names []string
		head := fmt.Sprintf("# Title: %s\n# Expires: %s\n# Homepage: https://github.com/caffinatedchicken/LessClucked\n# List: %s\n# Generated: %s\n# Entries: %d\n# Changed from the originals: merged, cleaned, sorted.\n",
			title(key), expires(list), key, m.GeneratedAt, len(lines))
		if !public {
			head += "# LOCAL USE ONLY: may contain data that must not be redistributed.\n"
		}
		for _, s := range b.sources {
			names = append(names, s.Name)
			head += fmt.Sprintf("# Source: %s (%s)\n#   Licence: %s\n", cmp.Or(s.Attribution, s.Name), s.Homepage, cmp.Or(s.License, "not checked"))
		}
		out := map[string][]byte{key + ".txt": []byte(head + "\n" + strings.Join(lines, "\n") + "\n")}
		if ip {
			out[key+".nft"] = nft(head, list, lines)
		} else {
			out[key+".hosts"] = []byte(head + "\n0.0.0.0 " + strings.Join(lines, "\n0.0.0.0 ") + "\n")
		}
		for _, n := range slices.Sorted(func(y func(string) bool) {
			for k := range out {
				if !y(k) {
					return
				}
			}
		}) {
			if err := write(n, out[n]); err != nil {
				return nil, err
			}
			m.Files = append(m.Files, FileInfo{Name: n, Entries: len(lines), SHA256: hash(string(out[n])), Sources: names})
		}
	}
	js, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := write("manifest.json", append(js, '\n')); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(tmp, "checksums.sha256"), []byte(sums.String()), 0o644); err != nil {
		return nil, err
	}
	return m, swap(tmp, dir)
}

// swap puts the finished directory in place and keeps the previous one as .old.
func swap(tmp, dir string) error {
	old := dir + ".old"
	if _, err := os.Stat(dir); err == nil {
		// Never replace a directory this program did not write.
		if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
			return fmt.Errorf("%s exists and is not a LessClucked output folder", dir)
		}
		if err := os.RemoveAll(old); err != nil {
			return err
		}
		if err := os.Rename(dir, old); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		_ = os.Rename(old, dir)
		return err
	}
	return nil
}

func nft(head, list string, lines []string) []byte {
	var b bytes.Buffer
	b.WriteString(head)
	b.WriteString("# Defines sets only. Loading this blocks nothing until you add a rule.\n\ntable inet lessclucked {\n")
	name := strings.ReplaceAll(list, "-", "_")
	for _, v := range []struct{ suffix, typ string }{{"v4", "ipv4_addr"}, {"v6", "ipv6_addr"}} {
		var part []string
		for _, l := range lines {
			if strings.Contains(l, ":") == (v.suffix == "v6") {
				part = append(part, l)
			}
		}
		fmt.Fprintf(&b, "\tset %s_%s {\n\t\ttype %s\n\t\tflags interval\n", name, v.suffix, v.typ)
		if len(part) > 0 {
			fmt.Fprintf(&b, "\t\telements = {\n\t\t\t%s\n\t\t}\n", strings.Join(part, ",\n\t\t\t"))
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.Bytes()
}
