package store

import (
	"sort"
	"sync"
)

// Memory is a thread-safe in-memory Store (tests, development).
type Memory struct {
	mu    sync.Mutex
	codes map[string]*Code
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{codes: make(map[string]*Code)} }

func (m *Memory) Redeem(code string) error {
	code = Normalize(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[code]
	if !ok {
		return ErrNotFound
	}
	if err := c.check(now()); err != nil {
		return err
	}
	c.Uses++
	return nil
}

func (m *Memory) Add(c *Code) error {
	c.Code = Normalize(c.Code)
	if c.CreatedAt == 0 {
		c.CreatedAt = now()
	}
	c.Active = true
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[c.Code] = c
	return nil
}

func (m *Memory) Revoke(code string) error {
	code = Normalize(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[code]
	if !ok {
		return ErrNotFound
	}
	c.Active = false
	return nil
}

func (m *Memory) Get(code string) (*Code, error) {
	code = Normalize(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[code]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (m *Memory) List() ([]*Code, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Code, 0, len(m.codes))
	for _, c := range m.codes {
		cp := *c
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

func (m *Memory) Close() error { return nil }
