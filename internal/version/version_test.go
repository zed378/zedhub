package version

import "testing"

func TestStringFormat(t *testing.T) {
	origVersion, origCommit, origDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = origVersion, origCommit, origDate
	})

	Version, Commit, Date = "1.2.3", "abc1234", "2026-12-14"
	if got, want := String(), "1.2.3 (commit abc1234, built 2026-12-14)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
