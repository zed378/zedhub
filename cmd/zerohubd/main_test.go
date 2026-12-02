package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"--version"}, &out); code != 0 {
		t.Fatalf("run returned exit code %d", code)
	}
	if got := out.String(); !strings.Contains(got, "zerohubd") || !strings.Contains(got, "version") {
		t.Fatalf("version output = %q, want zerohubd version", got)
	}
}

func TestRunLegacyVersionFlag(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"-version"}, &out); code != 0 {
		t.Fatalf("run returned exit code %d", code)
	}
	if got := out.String(); !strings.Contains(got, "zerohubd") || !strings.Contains(got, "version") {
		t.Fatalf("version output = %q, want zerohubd version", got)
	}
}

func TestRunHelp(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"--help"}, &out); code != 0 {
		t.Fatalf("run returned exit code %d", code)
	}
	if got := out.String(); !strings.Contains(got, "Usage:") || !strings.Contains(got, "--version") {
		t.Fatalf("help output = %q, want usage and version option", got)
	}
}
