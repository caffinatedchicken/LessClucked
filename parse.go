package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Parsed is the clean result of one feed: value -> output list.
type Parsed struct {
	Entries  map[string]string
	Rejected map[string]int // reason -> count
	Skipped  int            // valid lines we deliberately do not convert
}

func (p *Parsed) reject(why string) { p.Rejected[why]++ }

func (p *Parsed) add(value, list string) {
	if list == "skip" {
		p.Skipped++
		return
	}
	if isIPList(list) {
		pre, why := cleanIP(value)
		if why != "" {
			p.reject(why)
			return
		}
		value = pre.String()
	} else {
		d, why := cleanDomain(value)
		if why != "" {
			p.reject(why)
			return
		}
		value = d
	}
	// The same domain under two headings: the more serious one wins.
	if old, ok := p.Entries[value]; ok && strings.HasPrefix(old, "threats") {
		return
	}
	p.Entries[value] = list
}

type parser func(s *Source, body string, out *Parsed) error

var parsers map[string]parser

func init() {
	parsers = map[string]parser{
		"hosts": parseHosts, "plain": parsePlain, "adblock": parseAdblock,
		"spamhaus-json": parseSpamhaus, "dshield": parseDShield,
	}
}

func parse(s *Source, body string) (*Parsed, error) {
	body = strings.TrimLeft(body, "\ufeff") // byte order mark
	head := strings.ToLower(strings.TrimSpace(body[:min(len(body), 512)]))
	if strings.HasPrefix(head, "<!doctype") || strings.HasPrefix(head, "<html") {
		return nil, fmt.Errorf("got a web page instead of a list")
	}
	out := &Parsed{Entries: map[string]string{}, Rejected: map[string]int{}}
	if err := parsers[s.Format](s, body, out); err != nil {
		return nil, err
	}
	return out, nil
}

var section = regexp.MustCompile(`^#\s*<(/?)([^<>]+)>\s*$`)

func parseHosts(s *Source, body string, out *Parsed) error {
	var stack []string
	current := func() string {
		for i := len(stack) - 1; i >= 0; i-- {
			if l, ok := s.Sections[stack[i]]; ok {
				return l
			}
		}
		return s.List
	}
	for line := range strings.Lines(body) {
		line = strings.TrimSpace(line)
		if m := section.FindStringSubmatch(line); m != nil {
			name := strings.ToLower(m[2])
			if m[1] == "" {
				stack = append(stack, name)
			} else {
				for i := len(stack) - 1; i >= 0; i-- {
					if stack[i] == name {
						stack = stack[:i]
						break
					}
				}
			}
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "0.0.0.0", "127.0.0.1", "::", "::1":
			for _, h := range f[1:] {
				if h == "localhost" || strings.HasPrefix(h, "localhost.") {
					continue
				}
				out.add(h, current())
			}
		default:
			out.reject("not a blocking hosts line")
		}
	}
	return nil
}

func parsePlain(s *Source, body string, out *Parsed) error {
	for line := range strings.Lines(body) {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		if f := strings.Fields(line); len(f) == 1 {
			out.add(f[0], s.List)
		} else if len(f) > 1 {
			out.reject("more than one value on a line")
		}
	}
	return nil
}

var (
	abRule      = regexp.MustCompile(`^\|\|([a-zA-Z0-9._-]+)\^(?:\$(.+))?$`)
	abException = regexp.MustCompile(`^@@\|\|([a-zA-Z0-9._-]+)\^?(?:\$.*)?$`)
)

func wholeDomain(options string, thirdParty bool) bool {
	switch options {
	case "", "all", "document", "doc":
		return true
	case "third-party":
		return thirdParty
	}
	return false
}

// parseAdblock only takes rules that mean "this whole domain". Everything else
// (paths, element hiding, rules limited to some sites) is skipped, not guessed at.
func parseAdblock(s *Source, body string, out *Parsed) error {
	var excepted []string
	for line := range strings.Lines(body) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '!' || line[0] == '[' {
			continue
		}
		if m := abException.FindStringSubmatch(line); m != nil {
			excepted = append(excepted, strings.ToLower(m[1]))
			continue
		}
		m := abRule.FindStringSubmatch(line)
		if m == nil || !wholeDomain(m[2], s.ThirdParty) {
			out.Skipped++
			continue
		}
		list := s.List
		if s.PageList != "" && m[2] != "" && m[2] != "third-party" {
			list = s.PageList
		}
		out.add(m[1], list)
	}
	for _, d := range excepted {
		if _, ok := out.Entries[d]; ok {
			delete(out.Entries, d)
			out.reject("excepted by the source")
		}
	}
	return nil
}

func parseSpamhaus(s *Source, body string, out *Parsed) error {
	for line := range strings.Lines(body) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		var r struct{ CIDR, Type string }
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return fmt.Errorf("bad JSON line: %w", err)
		}
		if r.CIDR != "" {
			out.add(r.CIDR, s.List)
		} else if r.Type != "metadata" {
			out.reject("no cidr field")
		}
	}
	return nil
}

func parseDShield(s *Source, body string, out *Parsed) error {
	for line := range strings.Lines(body) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "Start" {
			continue
		}
		if len(f) < 3 {
			out.reject("short line")
			continue
		}
		out.add(f[0]+"/"+f[2], s.List)
	}
	return nil
}
