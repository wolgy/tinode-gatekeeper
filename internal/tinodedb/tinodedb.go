// Package tinodedb reads and writes tinode's PostgreSQL store directly, so the
// admin panel can list and manage accounts (tinode exposes no admin API for
// this). All writes are scoped, single-row UPDATEs by numeric user id.
package tinodedb

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Account is one tinode user as shown in the panel.
type Account struct {
	ID       string `json:"id"`        // int64 as string (JS-safe)
	Login    string `json:"login"`     // basic login (auth.uname without "basic:")
	Fn       string `json:"fn"`        // display name (public.fn)
	State    int16  `json:"state"`     // 0 ok / 10 suspended / 20 deleted
	Created  int64  `json:"created"`   // unix seconds
	LastSeen int64  `json:"last_seen"` // unix seconds, 0 if never
}

// AccountStore is the surface the admin layer depends on (fakeable in tests).
type AccountStore interface {
	List(ctx context.Context) ([]Account, error)
	SetState(ctx context.Context, id string, state int16) (found bool, err error)
	SetDisplayName(ctx context.Context, id, fn string) (found bool, err error)
	SetPassword(ctx context.Context, id, bcryptHash string) (found bool, err error)
}

// DB is the live pgx-backed AccountStore.
type DB struct{ pool *pgxpool.Pool }

// Open connects to tinode's Postgres and verifies reachability.
func Open(ctx context.Context, dsn string) (*DB, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &DB{pool: pool}, nil
}

// Close releases the pool.
func (d *DB) Close() { d.pool.Close() }

func parseID(id string) (int64, error) {
	uid, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid account id %q", id)
	}
	return uid, nil
}

func (d *DB) List(ctx context.Context) ([]Account, error) {
	rows, err := d.pool.Query(ctx, `
SELECT u.id, COALESCE(a.uname,''), COALESCE(u.public->>'fn',''), u.state,
       EXTRACT(epoch FROM u.createdat AT TIME ZONE 'UTC')::bigint,
       COALESCE(EXTRACT(epoch FROM u.lastseen AT TIME ZONE 'UTC')::bigint, 0)
FROM users u
LEFT JOIN auth a ON a.userid = u.id AND a.scheme = 'basic'
ORDER BY u.createdat, u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Account{}
	for rows.Next() {
		var id, created, last int64
		var uname, fn string
		var state int16
		if err := rows.Scan(&id, &uname, &fn, &state, &created, &last); err != nil {
			return nil, err
		}
		out = append(out, Account{
			ID:       strconv.FormatInt(id, 10),
			Login:    strings.TrimPrefix(uname, "basic:"),
			Fn:       fn,
			State:    state,
			Created:  created,
			LastSeen: last,
		})
	}
	return out, rows.Err()
}

func (d *DB) exec(ctx context.Context, sql string, args ...any) (bool, error) {
	tag, err := d.pool.Exec(ctx, sql, args...)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (d *DB) SetState(ctx context.Context, id string, state int16) (bool, error) {
	uid, err := parseID(id)
	if err != nil {
		return false, err
	}
	return d.exec(ctx, `UPDATE users SET state=$1, stateat=now(), updatedat=now() WHERE id=$2`, state, uid)
}

func (d *DB) SetDisplayName(ctx context.Context, id, fn string) (bool, error) {
	uid, err := parseID(id)
	if err != nil {
		return false, err
	}
	// The jsonb_typeof guard ensures we only ever set fn on an object (tinode's
	// public is always an object or null); it prevents jsonb_set from returning
	// NULL and wiping public should the value ever be a non-object.
	return d.exec(ctx, `UPDATE users SET public=jsonb_set(COALESCE(public::jsonb,'{}'::jsonb),'{fn}',to_jsonb($1::text))::json, updatedat=now() WHERE id=$2 AND jsonb_typeof(COALESCE(public::jsonb,'{}'::jsonb))='object'`, fn, uid)
}

func (d *DB) SetPassword(ctx context.Context, id, bcryptHash string) (bool, error) {
	uid, err := parseID(id)
	if err != nil {
		return false, err
	}
	return d.exec(ctx, `UPDATE auth SET secret=$1 WHERE userid=$2 AND scheme='basic'`, bcryptHash, uid)
}

var _ AccountStore = (*DB)(nil)
