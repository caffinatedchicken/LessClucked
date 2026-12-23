package main

import (
	"database/sql"
	"errors"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const schema = `
CREATE TABLE IF NOT EXISTS sources (
	name          TEXT PRIMARY KEY,
	status        TEXT NOT NULL DEFAULT 'new',   -- new, ok, failed, quarantined
	message       TEXT NOT NULL DEFAULT '',
	last_try      INTEGER NOT NULL DEFAULT 0,
	last_ok       INTEGER NOT NULL DEFAULT 0,
	last_changed  INTEGER NOT NULL DEFAULT 0,
	entry_count   INTEGER NOT NULL DEFAULT 0,
	etag          TEXT NOT NULL DEFAULT '',
	last_modified TEXT NOT NULL DEFAULT '',
	body_hash     TEXT NOT NULL DEFAULT '',
	config_hash   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sightings (
	source     TEXT NOT NULL REFERENCES sources(name) ON DELETE CASCADE,
	value      TEXT NOT NULL,                    -- domain or CIDR
	list       TEXT NOT NULL,
	first_seen INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL,
	active     INTEGER NOT NULL,                 -- 0 = the source has since removed it
	PRIMARY KEY (source, value)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sightings_value ON sightings(value);
`

type State struct {
	Name, Status, Message        string
	LastTry, LastOK, LastChanged int64
	Count                        int
	ETag, LastModified           string
	BodyHash, ConfigHash         string
}

type Sighting struct {
	Source, Value, List string
	First, Last         int64
	Active              bool
}

type Store struct{ db *sql.DB }

func openStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite3", "file:"+path+"?_foreign_keys=1&_busy_timeout=5000")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) State(name string) (State, error) {
	st := State{Name: name, Status: "new"}
	err := s.db.QueryRow(`SELECT status,message,last_try,last_ok,last_changed,entry_count,etag,last_modified,body_hash,config_hash
		FROM sources WHERE name=?`, name).Scan(&st.Status, &st.Message, &st.LastTry, &st.LastOK, &st.LastChanged,
		&st.Count, &st.ETag, &st.LastModified, &st.BodyHash, &st.ConfigHash)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return st, err
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func saveState(e execer, st State) error {
	_, err := e.Exec(`INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET
		status=excluded.status, message=excluded.message, last_try=excluded.last_try, last_ok=excluded.last_ok,
		last_changed=excluded.last_changed, entry_count=excluded.entry_count, etag=excluded.etag,
		last_modified=excluded.last_modified, body_hash=excluded.body_hash, config_hash=excluded.config_hash`,
		st.Name, st.Status, st.Message, st.LastTry, st.LastOK, st.LastChanged, st.Count, st.ETag, st.LastModified,
		st.BodyHash, st.ConfigHash)
	return err
}

func (s *Store) SaveState(st State) error { return saveState(s.db, st) }

// Replace records a good download. All or nothing: a crash leaves the old data in place.
func (s *Store) Replace(st State, entries map[string]string, now time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveState(tx, st); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE sightings SET active=0 WHERE source=?`, st.Name); err != nil {
		return err
	}
	q, err := tx.Prepare(`INSERT INTO sightings VALUES (?,?,?,?,?,1)
		ON CONFLICT(source,value) DO UPDATE SET list=excluded.list, last_seen=excluded.last_seen, active=1`)
	if err != nil {
		return err
	}
	defer q.Close()
	for v, l := range entries {
		if _, err := q.Exec(st.Name, v, l, now.Unix(), now.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Touch marks everything active as still there, after an unchanged download.
func (s *Store) Touch(st State, now time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveState(tx, st); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE sightings SET last_seen=? WHERE source=? AND active=1`, now.Unix(), st.Name); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) query(where string, args ...any) ([]Sighting, error) {
	rows, err := s.db.Query(`SELECT source,value,list,first_seen,last_seen,active FROM sightings WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sighting
	for rows.Next() {
		var g Sighting
		if err := rows.Scan(&g.Source, &g.Value, &g.List, &g.First, &g.Last, &g.Active); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// KeepOnly deletes everything from sources not in keep. The public database goes
// through this, so data we may not redistribute can never be uploaded with it.
func (s *Store) KeepOnly(keep map[string]bool) error {
	rows, err := s.db.Query(`SELECT name FROM sources`)
	if err != nil {
		return err
	}
	var drop []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		if !keep[n] {
			drop = append(drop, n)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(drop) == 0 {
		return err
	}
	for _, n := range drop {
		if _, err := s.db.Exec(`DELETE FROM sources WHERE name=?`, n); err != nil {
			return err
		}
	}
	_, err = s.db.Exec(`VACUUM`) // deleted rows would otherwise still sit in the file
	return err
}
