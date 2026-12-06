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

func TestCommandPassesBootstrapOptions(t *testing.T) {
	for _, args := range [][]string{nil, {"--config", "/config/agent.json", "--socket=/run/custom/agent.sock"}} {
		var stdout, stderr bytes.Buffer
		calls := 0
		type ctxKey struct{}
		key := ctxKey{}
		ctx := context.WithValue(context.Background(), key, "process")
		runner := func(got context.Context, configPath, socketPath string, diagnostic io.Writer) error {
			calls++
			if got.Value(key) != "process" || diagnostic != &stderr {
				t.Fatal("bootstrap lost process context or stderr")
			}
			if len(args) == 0 {
				if configPath != defaultConfigPath || socketPath != "" {
					t.Fatal("omitted options were not delegated (config default is ADR-112, socket default is localapi)")
				}
			} else if configPath != "/config/agent.json" || socketPath != "/run/custom/agent.sock" {
				t.Fatal("explicit bootstrap paths were not preserved")
			}
			return nil
		}
		if code := runWith(ctx, args, &stdout, &stderr, runner); code != 0 || calls != 1 || stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("run = %d, calls = %d; unexpected output: %q %q", code, calls, stdout.String(), stderr.String())
		}
	}
}

func TestAB21_CommandClassifiesBootstrapErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{bootstrap.ErrUnsupported, "unsupported operating system"},
		{bootstrap.ErrConfig, "invalid agent configuration"},
		{bootstrap.ErrLock, "state directory unavailable or already held"},
		{bootstrap.ErrShutdown, "daemon shutdown incomplete"},
	} {
		var stdout, stderr bytes.Buffer
		runner := func(context.Context, string, string, io.Writer) error {
			return errors.Join(tc.err, errors.New("SYNTHETIC_ERROR_MARKER"))
		}
		if code := runWith(context.Background(), nil, &stdout, &stderr, runner); code != 1 || !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), "SYNTHETIC_ERROR_MARKER") || stdout.Len() != 0 {
			t.Fatal("typed bootstrap failure lost its safe classification or leaked its cause")
		}
	}
}

func TestCommandInformationalFlagsDoNotStart(t *testing.T) {
	for _, arg := range []string{"--version", "-version", "--help", "-h"} {
		var stdout, stderr bytes.Buffer
		runner := func(context.Context, string, string, io.Writer) error {
			t.Fatal("informational invocation started bootstrap")
			return nil
		}
		if code := runWith(context.Background(), []string{arg}, &stdout, &stderr, runner); code != 0 || stdout.Len() == 0 || stderr.Len() != 0 {
			t.Fatalf("informational result = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
		}
	}
}

func TestAB21_CommandRejectsUsageBeforeBootstrap(t *testing.T) {
	for _, args := range [][]string{{"--unknown=SYNTHETIC_ARG_MARKER"}, {"--config"}, {"--socket"}, {"positional"}, {"--config="}, {"--socket="}, {"--", "positional"}} {
		var stdout, stderr bytes.Buffer
		runner := func(context.Context, string, string, io.Writer) error {
			t.Fatal("invalid invocation started bootstrap")
			return nil
		}
		if code := runWith(context.Background(), args, &stdout, &stderr, runner); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("usage result = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), "SYNTHETIC_ARG_MARKER") {
			t.Fatal("usage output disclosed argument")
		}
	}
}

func TestAB10_AB21_CommandFailureAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel bool
		err    error
		code   int
	}{
		{"startup", false, errors.New("SYNTHETIC_ERROR_MARKER"), 1},
		{"uncanceled", false, context.Canceled, 1},
		{"clean", true, nil, 0},
		{"canceled", true, context.Canceled, 0},
		{"cleanup", true, errors.Join(context.Canceled, errors.New("SYNTHETIC_ERROR_MARKER")), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var stdout, stderr bytes.Buffer
			runner := func(got context.Context, _, _ string, _ io.Writer) error {
				if tc.cancel {
					cancel()
					<-got.Done()
				}
				return tc.err
			}
			if code := runWith(ctx, nil, &stdout, &stderr, runner); code != tc.code {
				t.Fatalf("exit = %d, want %d", code, tc.code)
			}
			if stdout.Len() != 0 || strings.Contains(stderr.String(), "SYNTHETIC_ERROR_MARKER") || (tc.code == 0 && stderr.Len() != 0) || (tc.code == 1 && stderr.Len() == 0) {
				t.Fatal("failure/cancellation output violated the diagnostic boundary")
			}
		})
	}
}
