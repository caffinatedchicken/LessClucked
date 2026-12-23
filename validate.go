package main

import (
	"bufio"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

// Ranges that must never end up in a blocklist.
var reserved = func() (out []netip.Prefix) {
	for _, s := range strings.Fields(`
		0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
		192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15
		198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
		::/8 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16
		3fff::/20 fc00::/7 fe80::/10 fec0::/10 ff00::/8`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

// A single line may not block more than this much of the internet.
const minBits4, minBits6 = 10, 19

// cleanIP returns the canonical CIDR form, or a reason for rejecting it.
func cleanIP(s string) (netip.Prefix, string) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		q, err := netip.ParsePrefix(s)
		if err != nil {
			return p, "not an IP or CIDR"
		}
		p = q
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return p, "not an IP or CIDR"
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		return p, "IPv4-mapped range"
	}
	p = p.Masked()
	if (p.Addr().Is4() && p.Bits() < minBits4) || (p.Addr().Is6() && p.Bits() < minBits6) {
		return p, "range too large"
	}
	for _, r := range reserved {
		if r.Overlaps(p) {
			return p, "private or reserved"
		}
	}
	return p, ""
}

var (
	label  = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	digits = regexp.MustCompile(`^[0-9]+$`)
)

var localTLD = map[string]bool{"local": true, "localhost": true, "localdomain": true, "lan": true,
	"internal": true, "test": true, "example": true, "invalid": true, "arpa": true, "home": true}

func cleanDomain(s string) (string, string) {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	parts := strings.Split(s, ".")
	if len(s) > 253 || len(parts) < 2 {
		return s, "not a full domain"
	}
	for _, p := range parts {
		if !label.MatchString(p) {
			return s, "not a valid domain"
		}
	}
	tld := parts[len(parts)-1]
	if digits.MatchString(tld) {
		return s, "an IP, not a domain"
	}
	if localTLD[tld] {
		return s, "local name"
	}
	return s, ""
}

// Allowlist always wins over every source.
type Allowlist struct {
	domains, suffixes map[string]bool
	parents           map[string]bool // blocking one of these in DNS would block a protected name below it
	nets              []netip.Prefix
}

func loadAllowlist(path string) (*Allowlist, error) {
	a := &Allowlist{domains: map[string]bool{}, suffixes: map[string]bool{}, parents: map[string]bool{}}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			a.nets = append(a.nets, p.Masked())
		} else if ip, err := netip.ParseAddr(line); err == nil {
			a.nets = append(a.nets, netip.PrefixFrom(ip, ip.BitLen()))
		} else if rest, ok := strings.CutPrefix(line, "*."); ok {
			a.suffixes[rest] = true
			a.protectParents(rest)
		} else {
			a.domains[line] = true
			a.protectParents(line)
		}
	}
	return a, sc.Err()
}

func (a *Allowlist) protectParents(d string) {
	for _, d, ok := strings.Cut(d, "."); ok; _, d, ok = strings.Cut(d, ".") {
		a.parents[d] = true
	}
}

func (a *Allowlist) hasNet(p netip.Prefix) bool {
	for _, n := range a.nets {
		if n.Overlaps(p) {
			return true
		}
	}
	return false
}

func (a *Allowlist) hasDomain(d string) bool {
	if a.domains[d] || a.parents[d] {
		return true
	}
	for {
		if a.suffixes[d] {
			return true
		}
		_, rest, ok := strings.Cut(d, ".")
		if !ok {
			return false
		}
		d = rest
	}
}
