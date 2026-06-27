package session

import (
	"testing"
	"time"
)

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestIssueVerify_RoundTrip(t *testing.T) {
	m := New("secret-key", time.Hour)
	tok := m.Issue("ken")
	login, err := m.Verify(tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if login != "ken" {
		t.Fatalf("login = %q, want ken", login)
	}
}

func TestVerify_RejectsTamperedSignature(t *testing.T) {
	m := New("secret-key", time.Hour)
	tok := m.Issue("ken")
	if _, err := m.Verify(tok + "x"); err != ErrInvalid {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}

func TestVerify_RejectsWrongKey(t *testing.T) {
	tok := New("key-a", time.Hour).Issue("ken")
	if _, err := New("key-b", time.Hour).Verify(tok); err != ErrInvalid {
		t.Fatalf("want ErrInvalid for wrong key, got %v", err)
	}
}

func TestVerify_RejectsExpired(t *testing.T) {
	m := New("secret-key", time.Hour)
	m.now = fixedClock(time.Unix(1000, 0))
	tok := m.Issue("ken")
	m.now = fixedClock(time.Unix(1000+3601, 0))
	if _, err := m.Verify(tok); err != ErrInvalid {
		t.Fatalf("want ErrInvalid for expired, got %v", err)
	}
}

func TestVerify_RejectsMalformed(t *testing.T) {
	m := New("secret-key", time.Hour)
	for _, bad := range []string{"", "nodot", "a.b.c", "!!!.@@@"} {
		if _, err := m.Verify(bad); err != ErrInvalid {
			t.Fatalf("want ErrInvalid for %q, got %v", bad, err)
		}
	}
}
