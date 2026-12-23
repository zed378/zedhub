package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type limitedOutputWriter struct{ remaining int }

type silentShortWriter struct{}

func (silentShortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestRelayVersionSilentShortWrite(t *testing.T) {
	var diagnostic bytes.Buffer
	if code := run([]string{"--version"}, silentShortWriter{}, &diagnostic); code != 1 || diagnostic.Len() != 0 {
		t.Fatalf("truncated version returned code %d and %d diagnostic bytes", code, diagnostic.Len())
	}
}

func (w *limitedOutputWriter) Write(p []byte) (int, error) {
	if len(p) <= w.remaining {
		w.remaining -= len(p)
		return len(p), nil
	}
	n := w.remaining
	w.remaining = 0
	return n, errors.New("synthetic-output-secret-canary")
}

// P0-01, AB-21: failed or partial help output is unsuccessful without exposing
// the output destination's potentially sensitive error text.
func TestAB21_RelayOutputWriteFailure(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"default", nil},
		{"help", []string{"--help"}},
		{"short help", []string{"-h"}},
		{"help and version", []string{"--help", "--version"}},
		{"help with config", []string{"--config", "synthetic-" + "canary", "--help"}},
		{"version", []string{"--version"}},
	} {
		for _, limit := range []int{0, 8, 110} {
			if tt.name == "version" && limit == 110 {
				continue
			}
			t.Run(fmt.Sprintf("%s/bytes=%d", tt.name, limit), func(t *testing.T) {
				var diagnostic bytes.Buffer
				if code := run(tt.args, &limitedOutputWriter{remaining: limit}, &diagnostic); code != 1 {
					t.Fatalf("output failure returned exit code %d, want 1", code)
				}
				if strings.Contains(diagnostic.String(), "canary") {
					t.Fatal("output failure leaked writer error")
				}
			})
		}
	}
}
