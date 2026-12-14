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

func TestServeHelpSilentShortWrite(t *testing.T) {
	var diagnostic bytes.Buffer
	if code := run([]string{"serve", "--help"}, silentShortWriter{}, &diagnostic); code != 1 || diagnostic.Len() != 0 {
		t.Fatalf("truncated help returned code %d and %d diagnostic bytes", code, diagnostic.Len())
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

// P1-06, AB-21: preflight help must not report success after a failed write or
// disclose the output destination's error text.
func TestAB21_ControllerServeHelpWriteFailure(t *testing.T) {
	for _, help := range []string{"--help", "-h"} {
		for _, limit := range []int{0, 8} {
			t.Run(fmt.Sprintf("%s/bytes=%d", help, limit), func(t *testing.T) {
				var diagnostic bytes.Buffer
				if code := run([]string{"serve", help}, &limitedOutputWriter{remaining: limit}, &diagnostic); code != 1 {
					t.Fatalf("output failure returned exit code %d, want 1", code)
				}
				if strings.Contains(diagnostic.String(), "canary") {
					t.Fatal("output failure leaked writer error")
				}
			})
		}
	}
}
