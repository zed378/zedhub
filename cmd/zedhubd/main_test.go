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
	if got := out.String(); !strings.Contains(got, "zedhubd") || !strings.Contains(got, "version") {
		t.Fatalf("version output = %q, want zedhubd version", got)
	}
}

func TestRunLegacyVersionFlag(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"-version"}, &out); code != 0 {
		t.Fatalf("run returned exit code %d", code)
	}
	if got := out.String(); !strings.Contains(got, "zedhubd") || !strings.Contains(got, "version") {
		t.Fatalf("version output = %q, want zedhubd version", got)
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

func TestAB10_AB21_RunFailsClosedWithoutConfiguration(t *testing.T) {
	for _, args := range [][]string{nil, {"--unknown"}, {"--config"}} {
		var out bytes.Buffer
		if run(args, &out) == 0 {
			t.Fatalf("accepted incomplete invocation %v", args)
		}
	}
}
