// Package store holds invite codes and validates/consumes them. Two backends
// implement the same Store surface: an in-memory one (tests) and a persistent
// SQLite one (production).
package store

import (
	"errors"
	"strings"
	"time"
)

// Redemption errors.
var (
	ErrNotFound  = errors.New("code not found")
	ErrInactive  = errors.New("code revoked")
	ErrExpired   = errors.New("code expired")
	ErrExhausted = errors.New("code usage limit reached")
)

// Code is a single invite code record.
type Code struct {
	Code      string `json:"code"`
	MaxUses   int    `json:"max_uses"`   // 0 = unlimited
	Uses      int    `json:"uses"`       // times redeemed
	ExpiresAt int64  `json:"expires_at"` // unix seconds, 0 = never
	Active    bool   `json:"active"`
	CreatedAt int64  `json:"created_at"`
	Note      string `json:"note,omitempty"`
}

func (c *Code) check(now int64) error {
	switch {
	case !c.Active:
		return ErrInactive
	case c.ExpiresAt != 0 && now >= c.ExpiresAt:
		return ErrExpired
	case c.MaxUses != 0 && c.Uses >= c.MaxUses:
		return ErrExhausted
	default:
		return nil
	}
}

// Normalize canonicalizes a code for storage and lookup.
func Normalize(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

// Store is the persistence surface. The plugin only needs Redeem; the admin API
// uses the rest.
type Store interface {
	// Redeem validates the code and consumes one use atomically.
	Redeem(code string) error
	// Add inserts (or replaces) a code.
	Add(c *Code) error
	// Revoke deactivates a code.
	Revoke(code string) error
	// Get returns a single code or ErrNotFound.
	Get(code string) (*Code, error)
	// List returns all codes, newest first.
	List() ([]*Code, error)
	// RecordRedemption notes that `login` registered using invite `code`
	// (first write per login wins). login must already be lower-cased (as
	// basicLogin returns it); the store does not transform it. code is normalized.
	RecordRedemption(login, code string) error
	// RedemptionMap returns login→code for all recorded redemptions.
	RedemptionMap() (map[string]string, error)
	// Close releases resources.
	Close() error
}

func now() int64 { return time.Now().Unix() }
