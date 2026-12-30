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
	count, err := countProcessFiles(".", len(entries))
	if err != nil || count != uint64(len(entries)) {
		t.Fatal("exact bound refused")
	}
	if _, err := countProcessFiles(".", len(entries)-1); !errors.Is(err, errProcessFiles) {
		t.Fatal("descriptor scan exceeded its bound")
	}
	if _, err := countProcessFiles("synthetic-missing-fd", maxProcessFiles); err != errProcessFiles {
		t.Fatal("filesystem error not sanitized")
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
