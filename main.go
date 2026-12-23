// LessClucked collects public blocklists, checks them and builds its own.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"
)

const usage = `LessClucked %s - free threat intelligence, no premium walls.

  lessclucked update [--public] [--force] [--accept NAME]   download and check sources
  lessclucked build  [--public] [--out DIR]                 write the lists
  lessclucked why    IP-OR-DOMAIN                           show who listed it, and when
  lessclucked gaps   [--all] WORD                           what sources on trial have and we lack
  lessclucked overlap                                       what each source adds, and how old it is
  lessclucked status                                        show every source

--public uses only sources we may redistribute, and removes all others from the database.
--accept takes a quarantined source's new version after you have looked at it.
All commands: --config sources.yaml --allowlist allowlist.txt --db lessclucked.db
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, newFetcher(), time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, w io.Writer, f *Fetcher, now time.Time) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(w, usage, version)
		return nil
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	config := fs.String("config", "sources.yaml", "source list")
	allowPath := fs.String("allowlist", "allowlist.txt", "never block these")
	dbPath := fs.String("db", "lessclucked.db", "database file")
	public := fs.Bool("public", false, "redistributable sources only")
	force := fs.Bool("force", false, "ignore the download interval")
	accept := fs.String("accept", "", "accept this source's new version")
	all := fs.Bool("all", false, "show everything")
	out := fs.String("out", "", "output folder")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch cmd {
	case "update", "build", "why", "gaps", "overlap", "status":
	default:
		return fmt.Errorf("unknown command %q, try: lessclucked help", cmd)
	}
	cfg, err := loadConfig(*config)
	if err != nil {
		return err
	}
	allow, err := loadAllowlist(*allowPath)
	if err != nil {
		return err
	}
	db, err := openStore(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	switch cmd {
	case "update":
		return cmdUpdate(ctx, w, db, f, cfg, *public, *force, *accept, now)
	case "build":
		if *out == "" {
			*out = "dist/local"
			if *public {
				*out = "dist/public"
			}
		}
		m, err := build(db, cfg, allow, *out, *public, now)
		if err != nil {
			return err
		}
		for _, x := range m.Files {
			fmt.Fprintf(w, "%-44s %7d entries\n", x.Name, x.Entries)
		}
		for _, p := range m.Protected {
			fmt.Fprintf(w, "protected %s from %s\n", p.Value, p.Source)
		}
		for _, s := range m.Sources {
			if s.Excluded != "" {
				fmt.Fprintf(w, "left out %s: %s\n", s.Name, s.Excluded)
			}
		}
		fmt.Fprintf(w, "written to %s\n", *out)
		return nil
	case "overlap":
		return cmdOverlap(w, db, cfg, now)
	case "gaps":
		if fs.NArg() != 1 || strings.HasPrefix(fs.Arg(0), "-") {
			return fmt.Errorf("usage: lessclucked gaps [--all] WORD, for example: lessclucked gaps apple")
		}
		return cmdGaps(w, db, cfg, allow, strings.ToLower(fs.Arg(0)), *all)
	case "why":
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: lessclucked why IP-OR-DOMAIN")
		}
		trial := map[string]bool{}
		for _, s := range cfg.Sources {
			trial[s.Name] = s.Trial
		}
		return cmdWhy(w, db, allow, trial, fs.Arg(0))
	default:
		for i := range cfg.Sources {
			s := &cfg.Sources[i]
			st, err := db.State(s.Name)
			if err != nil {
				return err
			}
			if s.Disabled {
				st.Status = "disabled"
			}
			fmt.Fprintf(w, "%-18s %-12s %7d entries  publish=%-5t %s %s\n", s.Name, st.Status, st.Count, s.Publish, stamp(st.LastOK), st.Message)
		}
		return nil
	}
}

func cmdUpdate(ctx context.Context, w io.Writer, db *Store, f *Fetcher, cfg *Config, public, force bool, accept string, now time.Time) error {
	keep, known, active, broken := map[string]bool{}, false, 0, 0
	for _, s := range cfg.Sources {
		if s.Publish && !s.Disabled {
			keep[s.Name] = true
		}
		known = known || s.Name == accept
	}
	if accept != "" && !known {
		return fmt.Errorf("no source called %q", accept)
	}
	if public {
		if err := db.KeepOnly(keep); err != nil {
			return err
		}
	}
	for i := range cfg.Sources {
		s := &cfg.Sources[i]
		if s.Disabled || (public && !s.Publish) {
			continue
		}
		active++
		st, p, err := updateSource(ctx, db, f, s, now, force, accept == s.Name)
		if err != nil {
			return err
		}
		if st.Status != "ok" {
			broken++
		}
		fmt.Fprintf(w, "%-18s %-12s %7d entries  %s\n", s.Name, st.Status, st.Count, st.Message)
		if p != nil {
			if p.Skipped > 0 {
				fmt.Fprintf(w, "    %d lines skipped on purpose\n", p.Skipped)
			}
			for why, n := range p.Rejected {
				fmt.Fprintf(w, "    %d rejected: %s\n", n, why)
			}
		}
	}
	if active > 0 && broken == active {
		return fmt.Errorf("every source failed")
	}
	return nil
}

func cmdWhy(w io.Writer, db *Store, allow *Allowlist, trial map[string]bool, q string) error {
	q = strings.TrimSpace(q)
	var hits []Sighting
	var allowed bool
	if a, err := netip.ParseAddr(q); err == nil {
		a = a.Unmap()
		allowed = allow.hasNet(netip.PrefixFrom(a, a.BitLen()))
		rows, err := db.query(`list LIKE '%-ip'`)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if p, err := netip.ParsePrefix(r.Value); err == nil && p.Contains(a) {
				hits = append(hits, r)
			}
		}
	} else {
		d, bad := cleanDomain(q)
		if bad != "" {
			return fmt.Errorf("%q: %s", q, bad)
		}
		allowed = allow.hasDomain(d)
		for d := d; strings.Contains(d, "."); {
			rows, err := db.query(`value=? AND list LIKE '%-domains'`, d)
			if err != nil {
				return err
			}
			hits = append(hits, rows...)
			_, d, _ = strings.Cut(d, ".")
		}
	}
	if len(hits) == 0 {
		fmt.Fprintf(w, "%s: no source has listed it. That does not prove it is safe.\n", q)
	}
	for _, h := range hits {
		state := "listed now"
		if !h.Active {
			state = "removed by the source"
		}
		if trial[h.Source] {
			state += ", on trial so not used"
		}
		via := ""
		if h.Value != q && h.Value != q+"/32" && h.Value != q+"/128" {
			via = " via " + h.Value
		}
		fmt.Fprintf(w, "%s%s: %s on %s, %s (first seen %s, last seen %s)\n", q, via, h.Source, h.List, state, stamp(h.First), stamp(h.Last))
	}
	if allowed {
		fmt.Fprintln(w, "The allowlist protects it, so it is never blocked.")
	}
	return nil
}
