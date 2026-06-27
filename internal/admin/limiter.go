package admin

import (
	"sync"
	"time"
)

// limiter is a fixed-window per-key failed-attempt throttle. Keyed by client IP.
type limiter struct {
	mu     sync.Mutex
	fails  map[string][]int64 // key -> unix secs of recent failures
	max    int
	window time.Duration
	now    func() time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{fails: make(map[string][]int64), max: max, window: window, now: time.Now}
}

func (l *limiter) prune(key string, nowSec int64) []int64 {
	cutoff := nowSec - int64(l.window.Seconds())
	kept := l.fails[key][:0]
	for _, ts := range l.fails[key] {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	// Drop the key entirely once it has no live failures, so the map can't grow
	// unbounded under a scan from many distinct IPs (the panel is public-facing).
	if len(kept) == 0 {
		delete(l.fails, key)
		return nil
	}
	l.fails[key] = kept
	return kept
}

// blocked reports whether key has reached the failure limit within the window.
func (l *limiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, l.now().Unix())) >= l.max
}

// fail records a failed attempt for key.
func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	nowSec := l.now().Unix()
	l.prune(key, nowSec)
	l.fails[key] = append(l.fails[key], nowSec)
}

// reset clears failures for key (call on a successful login).
func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}
