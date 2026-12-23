package main

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"
)

// Source is one feed in sources.yaml. Adding a feed in a known format needs no code.
type Source struct {
	Name         string            `yaml:"name"`
	URL          string            `yaml:"url"`
	Homepage     string            `yaml:"homepage"`
	Format       string            `yaml:"format"` // hosts, plain, adblock, spamhaus-json, dshield
	List         string            `yaml:"list"`   // which output list entries go in, e.g. threats-ip
	Sections     map[string]string `yaml:"sections"`
	PageList     string            `yaml:"page_list"` // adblock: list for rules that block visiting the site itself
	License      string            `yaml:"license"`
	LicenseGroup string            `yaml:"license_group"` // sources only share a public file if this matches
	Attribution  string            `yaml:"attribution"`
	Publish      bool              `yaml:"publish"`
	Disabled     bool              `yaml:"disabled"`
	Trial        bool              `yaml:"trial"` // fetched and recorded, never written to a list
	ThirdParty   bool              `yaml:"third_party"`

	IntervalHours    int     `yaml:"interval_hours"`
	MinEntries       int     `yaml:"min_entries"`
	AllowEmpty       bool    `yaml:"allow_empty"`
	MaxGrowth        float64 `yaml:"max_growth"`
	MaxShrink        float64 `yaml:"max_shrink"`
	StaleDays        int     `yaml:"stale_days"`
	MaxUnchangedDays int     `yaml:"max_unchanged_days"`
}

type Config struct {
	Sources []Source `yaml:"sources"`
}

var slug = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func isIPList(l string) bool     { return strings.HasSuffix(l, "-ip") }
func isDomainList(l string) bool { return strings.HasSuffix(l, "-domains") }

func validList(l string) bool {
	return slug.MatchString(l) && (isIPList(l) || isDomainList(l))
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.UnmarshalWithOptions(b, &c, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for i := range c.Sources {
		s := &c.Sources[i]
		bad := func(f string, a ...any) error {
			return fmt.Errorf("%s: source %q: %s", path, s.Name, fmt.Sprintf(f, a...))
		}
		if !slug.MatchString(s.Name) {
			return nil, bad("name must be lowercase letters, digits and dashes")
		}
		if seen[s.Name] {
			return nil, bad("listed twice")
		}
		seen[s.Name] = true
		u, err := url.Parse(s.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "file") {
			return nil, bad("url must be https:// (or file:// for a local list)")
		}
		if parsers[s.Format] == nil {
			return nil, bad("unknown format %q", s.Format)
		}
		if !validList(s.List) {
			return nil, bad("list %q must end in -ip or -domains", s.List)
		}
		for k, l := range s.Sections {
			if l != "skip" && !validList(l) {
				return nil, bad("section %q: bad list %q", k, l)
			}
		}
		if s.PageList == "" {
			s.PageList = s.List
		}
		if !validList(s.PageList) {
			return nil, bad("bad page_list %q", s.PageList)
		}
		if s.Publish && (s.License == "" || !slug.MatchString(s.LicenseGroup) || s.Attribution == "") {
			return nil, bad("publish: true needs license, license_group and attribution")
		}
		if s.Publish && u.Scheme != "https" {
			return nil, bad("a local file cannot be published")
		}
		def := func(p *int, v int) {
			if *p == 0 {
				*p = v
			}
		}
		def(&s.IntervalHours, 12)
		def(&s.MinEntries, 1)
		def(&s.StaleDays, 14)
		def(&s.MaxUnchangedDays, 180)
		if s.MaxGrowth == 0 {
			s.MaxGrowth = 2
		}
		if s.MaxShrink == 0 {
			s.MaxShrink = 0.5
		}
	}
	return &c, nil
}
