package main

import (
	"bytes"
	"strings"
	"testing"
)

// P0-01, AB-21: fuzz only the existing scaffold; no P2 listeners are started.
func FuzzRelayArguments(f *testing.F) {
	for _, seed := range []string{"", "--version", "--help", "-h=false", "--version=invalid", "--\x00positional", "--version\x00--help"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			t.Skip()
		}
		args := strings.Split(input, "\x00")
		if input == "" {
			args = nil
		}
		var out, diagnostic bytes.Buffer
		code := run(args, &out, &diagnostic)
		if code != 0 && code != 2 {
			t.Fatal("unexpected exit code with working output writers")
		}
		if code == 2 {
			if out.Len() != 0 || (diagnostic.String() != "zedhub-relay: invalid arguments\n" && diagnostic.String() != "zedhub-relay: unexpected positional arguments\n") {
				t.Fatal("argument failure exposed untrusted input")
			}
		} else if diagnostic.Len() != 0 || (!strings.HasPrefix(out.String(), "Usage: zedhub-relay") && out.String() != "zedhub-relay "+version+"\n") {
			t.Fatal("successful arguments returned unexpected output")
		}
		var againOut, againDiagnostic bytes.Buffer
		if run(args, &againOut, &againDiagnostic) != code || againOut.String() != out.String() || againDiagnostic.String() != diagnostic.String() {
			t.Fatal("relay argument parsing is not repeatable")
		}
	})
}
