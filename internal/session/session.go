// Package session issues and verifies stateless, HMAC-signed admin session
// tokens. A token proves "this browser authenticated as <login>" with no
// server-side store: the signature (keyed by the gatekeeper admin token) plus an
// embedded expiry are self-validating.
package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ErrInvalid means the token is malformed, mis-signed, or expired.
var ErrInvalid = errors.New("invalid session token")

// Manager signs and verifies session tokens.
type Manager struct {
	key []byte
	ttl time.Duration
	now func() time.Time // injectable for tests
}

// New returns a Manager signing with key and issuing tokens valid for ttl. It
// panics on an empty key: an unset signing secret would make every token forgeable.
func New(key string, ttl time.Duration) *Manager {
	if key == "" {
		panic("session: signing key must not be empty")
	}
	return &Manager{key: []byte(key), ttl: ttl, now: time.Now}
}

// TTL is the lifetime of issued tokens (used to set cookie Max-Age).
func (m *Manager) TTL() time.Duration { return m.ttl }

// Issue returns a signed token for login, valid for the manager's TTL.
func (m *Manager) Issue(login string) string {
	exp := m.now().Add(m.ttl).Unix()
	payload := login + "|" + strconv.FormatInt(exp, 10)
	return enc([]byte(payload)) + "." + enc(m.sign(payload))
}

// Verify returns the login if the token is well-formed, correctly signed, and
// unexpired; otherwise ErrInvalid.
func (m *Manager) Verify(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", ErrInvalid
	}
	payloadB, err := dec(parts[0])
	if err != nil {
		return "", ErrInvalid
	}
	sigB, err := dec(parts[1])
	if err != nil {
		return "", ErrInvalid
	}
	payload := string(payloadB)
	if !hmac.Equal(sigB, m.sign(payload)) {
		return "", ErrInvalid
	}
	i := strings.LastIndexByte(payload, '|')
	if i < 0 {
		return "", ErrInvalid
	}
	exp, err := strconv.ParseInt(payload[i+1:], 10, 64)
	if err != nil {
		return "", ErrInvalid
	}
	if m.now().Unix() >= exp {
		return "", ErrInvalid
	}
	return payload[:i], nil
}

func (m *Manager) sign(payload string) []byte {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}

func enc(b []byte) string          { return base64.RawURLEncoding.EncodeToString(b) }
func dec(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
