package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunVersionFlags(t *testing.T) {
	for _, flag := range []string{"--version", "-version"} {
		t.Run(flag, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{flag}, &stdout, &stderr)

			if code != 0 {
				t.Fatalf("run() exit code = %d, want 0; stderr: %q", code, stderr.String())
			}
			if got, want := stdout.String(), "zedhub-controller dev\n"; got != want {
				t.Errorf("version output = %q, want %q", got, want)
			}
			if stderr.Len() != 0 {
				t.Errorf("version wrote to stderr: %q", stderr.String())
			}
		})
	}
}

func TestRunHelpFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--help"}, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0; stderr: %q", code, stderr.String())
	}
	for _, want := range []string{"Usage: zedhub-controller [flags]", "-help", "-version", "admin", "serve"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("help output %q does not contain %q", stdout.String(), want)
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("help wrote to stderr: %q", stderr.String())
	}
}
