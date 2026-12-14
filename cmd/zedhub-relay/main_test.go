package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{name: "default", want: "Usage: zedhub-relay"},
		{name: "long version", args: []string{"--version"}, want: "zedhub-relay " + version + "\n"},
		{name: "version", args: []string{"-version"}, want: "zedhub-relay " + version + "\n"},
		{name: "help", args: []string{"--help"}, want: "Usage: zedhub-relay"},
		{name: "short help", args: []string{"-h"}, want: "Usage: zedhub-relay"},
		{name: "unknown flag", args: []string{"--unknown"}, code: 2},
		{name: "unexpected argument", args: []string{"serve"}, code: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(tt.args, &stdout, &stderr); got != tt.code {
				t.Fatalf("exit code = %d, want %d; stderr: %s", got, tt.code, &stderr)
			}
			if tt.code == 0 {
				if !strings.Contains(stdout.String(), tt.want) {
					t.Errorf("stdout = %q, want %q", stdout.String(), tt.want)
				}
				if stderr.Len() != 0 {
					t.Errorf("unexpected stderr: %s", &stderr)
				}
			} else if stderr.Len() == 0 || stdout.Len() != 0 {
				t.Errorf("invalid arguments: stdout = %q, stderr = %q", stdout.String(), stderr.String())
			}
		})
	}
}

func TestVersionInjection(t *testing.T) {
	orig := version
	version = "v1.2.3"
	t.Cleanup(func() { version = orig })

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr: %q", code, stderr.String())
	}
	if got, want := stdout.String(), "zedhub-relay v1.2.3\n"; got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}
