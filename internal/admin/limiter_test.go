package admin

import (
	"testing"
	"time"
)

func TestLimiter_BlocksAfterMaxFailures(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(3, time.Minute)
	l.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if l.blocked("1.2.3.4") {
			t.Fatalf("blocked too early at attempt %d", i)
		}
		l.fail("1.2.3.4")
	}
	if !l.blocked("1.2.3.4") {
		t.Fatal("want blocked after 3 failures")
	}
	if l.blocked("9.9.9.9") {
		t.Fatal("other IP must not be blocked")
	}
}

func TestLimiter_WindowExpires(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(1, time.Minute)
	l.now = func() time.Time { return now }
	l.fail("1.2.3.4")
	if !l.blocked("1.2.3.4") {
		t.Fatal("want blocked")
	}
	now = now.Add(61 * time.Second)
	if l.blocked("1.2.3.4") {
		t.Fatal("window should have expired")
	}
}

func TestLimiter_SuccessClears(t *testing.T) {
	l := newLimiter(2, time.Minute)
	l.fail("1.2.3.4")
	l.fail("1.2.3.4")
	l.reset("1.2.3.4")
	if l.blocked("1.2.3.4") {
		t.Fatal("reset should clear failures")
	}
}
