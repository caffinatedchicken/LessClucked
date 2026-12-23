package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (s *Source) configHash() string {
	b, _ := json.Marshal([]any{version, s.URL, s.Format, s.List, s.Sections, s.PageList, s.ThirdParty})
	return hash(string(b))
}

// suspicious compares a new download with the last good one.
func suspicious(s *Source, st State, n int) string {
	switch {
	case n == 0 && s.AllowEmpty:
		return ""
	case n < s.MinEntries:
		return fmt.Sprintf("only %d entries, expected at least %d", n, s.MinEntries)
	case st.Count == 0:
		return ""
	case float64(n) > float64(st.Count)*s.MaxGrowth:
		return fmt.Sprintf("grew from %d to %d entries", st.Count, n)
	case float64(n) < float64(st.Count)*s.MaxShrink:
		return fmt.Sprintf("shrank from %d to %d entries", st.Count, n)
	}
	return ""
}

// updateSource runs one feed. A bad feed keeps its last good entries.
// The returned error is for database trouble only; feed trouble lands in State.
func updateSource(ctx context.Context, db *Store, f *Fetcher, s *Source, now time.Time, force, accept bool) (State, *Parsed, error) {
	st, err := db.State(s.Name)
	if err != nil {
		return st, nil, err
	}
	due := time.Unix(st.LastTry, 0).Add(time.Duration(s.IntervalHours)*time.Hour - 10*time.Minute)
	if !force && !accept && st.LastTry > 0 && st.ConfigHash == s.configHash() && now.Before(due) {
		st.Message = "not due yet"
		return st, nil, nil
	}
	st.LastTry = now.Unix()
	etag, mod := st.ETag, st.LastModified
	if accept || st.ConfigHash != s.configHash() {
		etag, mod = "", ""
	}
	bad := func(status, msg string) (State, *Parsed, error) {
		st.Status, st.Message = status, msg
		return st, nil, db.SaveState(st)
	}
	res, err := f.Get(ctx, s.URL, etag, mod)
	if err != nil {
		return bad("failed", err.Error())
	}
	if res.NotModified {
		st.Status, st.Message, st.LastOK = "ok", "unchanged", now.Unix()
		return st, nil, db.Touch(st, now)
	}
	p, err := parse(s, res.Body)
	if err != nil {
		return bad("failed", err.Error())
	}
	if why := suspicious(s, st, len(p.Entries)); why != "" && !accept {
		return bad("quarantined", why)
	}
	if h := hash(res.Body); h != st.BodyHash {
		st.BodyHash, st.LastChanged = h, now.Unix()
	}
	st.Status, st.Message, st.LastOK = "ok", "", now.Unix()
	st.Count, st.ETag, st.LastModified, st.ConfigHash = len(p.Entries), res.ETag, res.LastModified, s.configHash()
	return st, p, db.Replace(st, p.Entries, now)
}

// tooOld reports why a source may no longer be trusted, if so.
func tooOld(s *Source, st State, now time.Time) string {
	days := func(t int64) int { return int(now.Sub(time.Unix(t, 0)).Hours() / 24) }
	switch {
	case st.LastOK == 0:
		return "never fetched"
	case days(st.LastOK) > s.StaleDays:
		return fmt.Sprintf("no good download for %d days", days(st.LastOK))
	case days(st.LastChanged) > s.MaxUnchangedDays:
		return fmt.Sprintf("looks abandoned, unchanged for %d days", days(st.LastChanged))
	}
	return ""
}
