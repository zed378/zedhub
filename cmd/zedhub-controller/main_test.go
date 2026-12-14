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
			if got, want := stdout.String(), "zedhub-controller "+version+"\n"; got != want {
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

func TestVersionInjection(t *testing.T) {
	orig := version
	version = "v1.2.3"
	t.Cleanup(func() { version = orig })

	var stdout, stderr bytes.Buffer
	code := run([]string{"--version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0; stderr: %q", code, stderr.String())
	}
	if got, want := stdout.String(), "zedhub-controller v1.2.3\n"; got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("version wrote to stderr: %q", stderr.String())
	}
}

func TestServePreflightHelpAndInvalidConfig(t *testing.T) {
	t.Run("help", func(t *testing.T) {
		for _, flagArg := range []string{"--help", "-h"} {
			var stdout, stderr bytes.Buffer
			code := run([]string{"serve", flagArg}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("serve %s exit = %d, want 0; stderr=%q", flagArg, code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "Usage: zedhub-controller serve") {
				t.Fatalf("serve %s stdout = %q", flagArg, stdout.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("serve %s wrote to stderr: %q", flagArg, stderr.String())
			}
		}
	})

	t.Run("invalid_config_sanitized", func(t *testing.T) {
		const canary = "synthetic-serve-canary"
		var stdout, stderr bytes.Buffer
		code := run([]string{"serve", "--controller-id=" + canary + "\nforged"}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("invalid serve exit = %d, want 2", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("invalid serve wrote to stdout: %q", stdout.String())
		}
		if strings.Contains(stderr.String(), canary) || strings.Contains(stderr.String(), "forged") {
			t.Fatalf("invalid serve stderr leaked input: %q", stderr.String())
		}
		if !strings.Contains(stderr.String(), "event=start outcome=failure reason=failure") {
			t.Fatalf("missing start failure event in stderr: %q", stderr.String())
		}
	})
}
