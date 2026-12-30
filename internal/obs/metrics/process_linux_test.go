//go:build linux

package metrics

import (
	"errors"
	"os"
	"testing"
)

func TestProcessFileCountBound(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("missing package files")
	}
	count := func(limit int) (uint64, error) {
		dir, err := os.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = dir.Close() }()
		return countEntries(dir, limit)
	}
	n, err := count(len(entries))
	if err != nil || n != uint64(len(entries)) {
		t.Fatal("exact bound refused")
	}
	if _, err := count(len(entries) - 1); !errors.Is(err, errProcessFiles) {
		t.Fatal("descriptor scan exceeded its bound")
	}
}

func TestProcessFiles(t *testing.T) {
	r := registry(t, MaxSeries)
	refresh, err := RegisterProcess(r)
	if err != nil {
		t.Fatal(err)
	}
	refresh()
	before := processValues(t, r)
	if before["zedhub_process_open_files"] < 1 || before["zedhub_process_max_files"] < before["zedhub_process_open_files"] {
		t.Fatal("invalid file gauges")
	}
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	refresh()
	if processValues(t, r)["zedhub_process_open_files"] < before["zedhub_process_open_files"]+1 {
		t.Fatal("file count did not refresh")
	}
}
