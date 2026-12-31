package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

// FuzzDaemonArguments ensures zedhubd flag parsing never panics, returns only
// documented exit codes, never echoes arbitrary flag values on stderr (AB-21),
// and rejects conflicting or empty flags without starting an action.
func FuzzDaemonArguments(f *testing.F) {
	f.Add("--help", "")
	f.Add("--version", "")
	f.Add("--config", "/etc/zedhub/agent.json")
	f.Add("--config", "")
	f.Add("--socket", "/run/zedhub/zedhubd.sock")
	f.Add("--reset-identity", "--socket")
	f.Add("--clear-exit", "--config")
	f.Add("--install-service", "--uninstall-service")
	f.Add("--unknown-flag", "SYNTHETIC_SECRET_VALUE")
	f.Add("-", "--")

	f.Fuzz(func(t *testing.T, a1, a2 string) {
		if len(a1) > 1024 || len(a2) > 1024 {
			return
		}
		var args []string
		if a1 != "" {
			args = append(args, a1)
		}
		if a2 != "" {
			args = append(args, a2)
		}
		called := false
		start := func(context.Context, string, string, io.Writer) error {
			called = true
			return nil
		}
		reset := func(context.Context, string) error {
			called = true
			return nil
		}
		clearExit := func(context.Context, string) error {
			called = true
			return nil
		}

		var out, errBuf bytes.Buffer
		code := runCommand(context.Background(), args, &out, &errBuf, start, reset, clearExit)
		if code != 0 && code != 1 && code != 2 {
			t.Fatalf("unexpected exit code %d", code)
		}
		if code == 2 && called {
			t.Fatal("invalid arguments started a daemon action")
		}
		// AB-21: error output must stay fixed text and never echo raw input.
		if errBuf.Len() > 0 {
			msg := errBuf.String()
			for _, tok := range args {
				if len(tok) >= 12 && strings.Contains(msg, tok) {
					t.Fatal("stderr echoed argument value")
				}
			}
		}
	})
}
