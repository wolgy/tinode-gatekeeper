package store

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)
)

// SQLite is a persistent Store backed by a SQLite file.
type SQLite struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS codes (
  code       TEXT    PRIMARY KEY,
  max_uses   INTEGER NOT NULL DEFAULT 0,
  uses       INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0,
  active     INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  note       TEXT    NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS redemptions (
  login       TEXT    PRIMARY KEY,
  code        TEXT    NOT NULL,
  redeemed_at INTEGER NOT NULL
);`

// NewSQLite opens (and migrates) a SQLite-backed store at path.
func NewSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // WAL + single writer keeps it simple and race-free
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &SQLite{db: db}, nil
}

// Redeem atomically consumes one use if the code is valid; otherwise returns a
// precise error.
func (s *SQLite) Redeem(code string) error {
	code = Normalize(code)
	res, err := s.db.Exec(`
		UPDATE codes SET uses = uses + 1
		WHERE code = ?
		  AND active = 1
		  AND (expires_at = 0 OR expires_at > ?)
		  AND (max_uses = 0 OR uses < max_uses)`,
		code, now())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	// Nothing updated: figure out exactly why for a useful error/log.
	c, err := s.Get(code)
	if err != nil {
		return err // ErrNotFound or a real error
	}
	return c.check(now())
}

func (s *SQLite) Add(c *Code) error {
	c.Code = Normalize(c.Code)
	if c.CreatedAt == 0 {
		c.CreatedAt = now()
	}
	c.Active = true
	_, err := s.db.Exec(`
		INSERT INTO codes (code, max_uses, uses, expires_at, active, created_at, note)
		VALUES (?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(code) DO UPDATE SET
		  max_uses=excluded.max_uses, expires_at=excluded.expires_at,
		  active=1, note=excluded.note`,
		c.Code, c.MaxUses, c.Uses, c.ExpiresAt, c.CreatedAt, c.Note)
	return err
}

func (s *SQLite) Revoke(code string) error {
	res, err := s.db.Exec(`UPDATE codes SET active = 0 WHERE code = ?`, Normalize(code))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanCode(row interface{ Scan(...any) error }) (*Code, error) {
	var c Code
	var active int
	if err := row.Scan(&c.Code, &c.MaxUses, &c.Uses, &c.ExpiresAt, &active, &c.CreatedAt, &c.Note); err != nil {
		return nil, err
	}
	c.Active = active != 0
	return &c, nil
}

func (s *SQLite) Get(code string) (*Code, error) {
	row := s.db.QueryRow(`SELECT code, max_uses, uses, expires_at, active, created_at, note FROM codes WHERE code = ?`, Normalize(code))
	c, err := scanCode(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return c, err
}

func (s *SQLite) List() ([]*Code, error) {
	rows, err := s.db.Query(`SELECT code, max_uses, uses, expires_at, active, created_at, note FROM codes ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Code
	for rows.Next() {
		c, err := scanCode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLite) RecordRedemption(login, code string) error {
	_, err := s.db.Exec(
		`INSERT INTO redemptions (login, code, redeemed_at) VALUES (?, ?, ?)
		 ON CONFLICT(login) DO NOTHING`,
		login, Normalize(code), now())
	return err
}

func (s *SQLite) RedemptionMap() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT login, code FROM redemptions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := make(map[string]string)
	for rows.Next() {
		var login, code string
		if err := rows.Scan(&login, &code); err != nil {
			return nil, err
		}
		m[login] = code
	}
	return m, rows.Err()
}

func (s *SQLite) Close() error { return s.db.Close() }
