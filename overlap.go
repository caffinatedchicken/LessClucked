package main

import (
	"fmt"
	"io"
	"time"
)

// cmdOverlap shows how much each source adds that no other source has, and how
// long ago it last changed. Echoes and abandoned lists stand out.
func cmdOverlap(w io.Writer, db *Store, cfg *Config, now time.Time) error {
	rows, err := db.query(`active=1`)
	if err != nil {
		return err
	}
	// Sources on trial are not counted against the others: a merged list would
	// make the originals it copied from look like copies themselves.
	used := map[string]bool{}
	for _, s := range cfg.Sources {
		used[s.Name] = !s.Disabled && !s.Trial
	}
	seen := map[string]int{}
	for _, r := range rows {
		if used[r.Source] {
			seen[r.Value]++
		}
	}
	total, only := map[string]int{}, map[string]int{}
	for _, r := range rows {
		total[r.Source]++
		if n := seen[r.Value]; n == 0 || (n == 1 && used[r.Source]) {
			only[r.Source]++
		}
	}
	fmt.Fprintf(w, "%-20s %9s %10s %5s  %s\n", "source", "entries", "only here", "", "last change")
	for _, s := range cfg.Sources {
		n := total[s.Name]
		if s.Disabled || n == 0 {
			continue
		}
		st, err := db.State(s.Name)
		if err != nil {
			return err
		}
		age := "today"
		if d := int(now.Sub(time.Unix(st.LastChanged, 0)).Hours() / 24); d > 0 {
			age = fmt.Sprintf("%d days ago", d)
		}
		note := ""
		if s.Trial {
			note = "  (on trial)"
		}
		fmt.Fprintf(w, "%-20s %9d %10d %4d%%  %s%s\n", s.Name, n, only[s.Name], only[s.Name]*100/n, age, note)
	}
	fmt.Fprintln(w, "\"Only here\" compares exact entries with the sources we use, not those on trial. \"Last change\" counts from when this database first saw the list.")
	return nil
}
