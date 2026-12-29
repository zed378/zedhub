package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

func TestCommandClearExit(t *testing.T) {
	noStart := func(context.Context, string, string, io.Writer) error {
		t.Fatal("clear-exit started the daemon")
		return nil
	}
	noReset := func(context.Context, string) error {
		t.Fatal("clear-exit reset the identity")
		return nil
	}
	for name, tc := range map[string]struct {
		args  []string
		err   error
		code  int
		calls int
		out   string
	}{
		"cleared":     {args: []string{"--clear-exit", "--config", "/custom/agent.json"}, calls: 1, out: "leaves this host directly"},
		"failed":      {args: []string{"--clear-exit"}, err: bootstrap.ErrClearExit, code: 1, calls: 1, out: "can still be blocked"},
		"running":     {args: []string{"--clear-exit"}, err: bootstrap.ErrLock, code: 1, calls: 1, out: "stop zedhubd first"},
		"with socket": {args: []string{"--clear-exit", "--socket", "/run/x"}, code: 2, out: "invalid command usage"},
		"with reset":  {args: []string{"--clear-exit", "--reset-identity"}, code: 2, out: "invalid command usage"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			calls := 0
			clearExit := func(_ context.Context, path string) error {
				calls++
				if name == "cleared" && path != "/custom/agent.json" {
					t.Errorf("config path %q", path)
				}
				if tc.err == nil {
					return nil
				}
				return errors.Join(tc.err, errors.New(syntheticResetMarker()))
			}
			code := runCommand(context.Background(), tc.args, &stdout, &stderr, noStart, noReset, clearExit)
			text := stdout.String() + stderr.String()
			if code != tc.code || calls != tc.calls || !strings.Contains(text, tc.out) || strings.Contains(text, syntheticResetMarker()) {
				t.Fatalf("code=%d calls=%d output=%q", code, calls, text)
			}
		})
	}
}
