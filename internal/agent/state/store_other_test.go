//go:build !linux && !windows && !darwin

package state

import "testing"

// ADR-033: P1 platforms without protected storage must refuse every entry
// point with the fixed error, including calls on a zero-value store.
func TestFileStoreUnsupportedRound53(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != ErrUnsupportedPlatform || err.Error() != "agent state storage is unsupported on this operating system" {
			t.Fatalf("unsupported storage error: %v", err)
		}
	}
	s, err := OpenFileStore(t.TempDir())
	check(err)
	if s != nil {
		t.Fatal("unsupported platform returned a store")
	}
	s = &FileStore{}
	boot, err := s.CurrentBootID()
	check(err)
	if boot != ([16]byte{}) {
		t.Fatal("unsupported platform returned a boot ID")
	}
	rec, exists, err := s.Load(ExpectedBinding{}, false)
	check(err)
	if rec != nil || exists {
		t.Fatal("unsupported platform returned protected state")
	}
	check(s.Initialize(ExpectedBinding{}, false))
	check(s.Save(Record{}))
	check(s.Invalidate())
}
