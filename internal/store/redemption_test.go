package store

import "testing"

func testRedemptions(t *testing.T, s Store) {
	t.Helper()
	if err := s.RecordRedemption("ken", "AAAA-BBBB"); err != nil {
		t.Fatalf("record: %v", err)
	}
	// First-write-wins: a second record for the same login is ignored.
	if err := s.RecordRedemption("ken", "ZZZZ-ZZZZ"); err != nil {
		t.Fatalf("record 2: %v", err)
	}
	if err := s.RecordRedemption("amy", "CCCC-DDDD"); err != nil {
		t.Fatalf("record amy: %v", err)
	}
	m, err := s.RedemptionMap()
	if err != nil {
		t.Fatalf("map: %v", err)
	}
	if m["ken"] != "AAAA-BBBB" {
		t.Fatalf("ken code = %q, want AAAA-BBBB (first wins)", m["ken"])
	}
	if m["amy"] != "CCCC-DDDD" {
		t.Fatalf("amy code = %q", m["amy"])
	}
}

func TestSQLite_Redemptions(t *testing.T) {
	s, err := NewSQLite(t.TempDir() + "/g.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	testRedemptions(t, s)
}

func TestMemory_Redemptions(t *testing.T) { testRedemptions(t, NewMemory()) }
