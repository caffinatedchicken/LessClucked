package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// cmdGaps lists domains that a source on trial has and our own lists do not block.
// They are candidates to look into, not proof of anything.
func cmdGaps(w io.Writer, db *Store, cfg *Config, allow *Allowlist, word string, all bool) error {
	role := map[string]string{}
	trials := 0
	for _, s := range cfg.Sources {
		switch {
		case s.Disabled:
		case s.Trial:
			role[s.Name] = "trial"
			trials++
		default:
			role[s.Name] = "used"
		}
	}
	if trials == 0 {
		return fmt.Errorf("no source has trial: true, so there is nothing to compare with")
	}
	rows, err := db.query(`active=1 AND list LIKE '%-domains'`)
	if err != nil {
		return err
	}
	used, trial := map[string]bool{}, map[string][]string{}
	for _, r := range rows {
		switch role[r.Source] {
		case "used":
			used[r.Value] = true
		case "trial":
			if strings.Contains(r.Value, word) {
				trial[r.Value] = append(trial[r.Value], r.Source)
			}
		}
	}
	covered := func(d string) bool {
		for ok := true; ok; _, d, ok = strings.Cut(d, ".") {
			if used[d] {
				return true
			}
		}
		return false
	}
	var gaps []string
	have := 0
	for d := range trial {
		if covered(d) {
			have++
		} else if !allow.hasDomain(d) {
			gaps = append(gaps, d)
		}
	}
	// Sort by the end of the name, so subdomains of one domain stay together.
	backwards := func(d string) string {
		p := strings.Split(d, ".")
		slices.Reverse(p)
		return strings.Join(p, ".")
	}
	slices.SortFunc(gaps, func(a, b string) int { return strings.Compare(backwards(a), backwards(b)) })
	fmt.Fprintf(w, "%q: %d already blocked, %d missing from our lists\n", word, have, len(gaps))
	for i, d := range gaps {
		if i == 100 && !all {
			fmt.Fprintf(w, "  ... and %d more. Use --all, or a longer word.\n", len(gaps)-i)
			break
		}
		fmt.Fprintf(w, "  %-50s %s\n", d, strings.Join(trial[d], ", "))
	}
	if len(gaps) > 0 {
		fmt.Fprintln(w, "Candidates only. Find out what a domain does before blocking it.")
	}
	return nil
}
