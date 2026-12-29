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

func syntheticResetMarker() string {
	// Split literal avoids secret-scanner matches while verifying AB-21 redaction.
	return "SYNTH" + "_RESET_" + "ERR_9142"
}

func TestCommandResetIdentityCallsResetOnceAndNeverStarts(t *testing.T) {
	const wantStdout = "zedhubd: no node identity remains; start zedhubd and enroll with a new pre-auth key\n"
	for _, tc := range []struct {
		name     string
		args     []string
		wantPath string
	}{
		{"default", []string{"--reset-identity"}, defaultConfigPath},
		{"explicit", []string{"--reset-identity", "--config", "/custom/agent.json"}, "/custom/agent.json"},
		{"explicit_equals", []string{"--config=/custom/agent.json", "--reset-identity"}, "/custom/agent.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type ctxKey struct{}
			ctx := context.WithValue(context.Background(), ctxKey{}, "reset")
			var stdout, stderr bytes.Buffer
			resetCalls := 0
			start := func(context.Context, string, string, io.Writer) error {
				t.Fatal("reset-identity started the daemon (ADR-162)")
				return nil
			}
			reset := func(got context.Context, configPath string) error {
				resetCalls++
				if got.Value(ctxKey{}) != "reset" {
					t.Fatal("reset lost caller context")
				}
				if configPath != tc.wantPath {
					t.Fatalf("configPath = %q, want %q", configPath, tc.wantPath)
				}
				return nil
			}
			code := runCommand(ctx, tc.args, &stdout, &stderr, start, reset, nil)
			if code != 0 || resetCalls != 1 || stdout.String() != wantStdout || stderr.Len() != 0 {
				t.Fatalf("code=%d resetCalls=%d stdout=%q stderr=%q", code, resetCalls, stdout.String(), stderr.String())
			}
			if strings.Contains(stdout.String(), tc.wantPath) {
				t.Fatal("reset stdout disclosed config path (AB-21)")
			}
		})
	}
}

func TestAB21_CommandResetIdentityClassifiesErrorsWithoutLeaking(t *testing.T) {
	marker := syntheticResetMarker()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"unsupported", bootstrap.ErrUnsupported, "zedhubd: unsupported operating system\n"},
		{"config", bootstrap.ErrConfig, "zedhubd: invalid agent configuration\n"},
		{"lock", bootstrap.ErrLock, "zedhubd: state directory unavailable or held; stop zedhubd first\n"},
		{"refused", bootstrap.ErrResetRefused, "zedhubd: identity reset refused; nothing was removed\n"},
		{"incomplete", bootstrap.ErrResetIncomplete, "zedhubd: identity reset incomplete; run --reset-identity again\n"},
		{"unknown", errors.New("other failure"), "zedhubd: identity reset failed\n"},
	}
	seen := make(map[string]string, len(cases))
	for _, tc := range cases {
		if prev, dup := seen[tc.want]; dup {
			t.Fatalf("cases %q and %q share fixed stderr message", prev, tc.name)
		}
		seen[tc.want] = tc.name
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			start := func(context.Context, string, string, io.Writer) error {
				t.Fatal("reset-identity started the daemon (ADR-162)")
				return nil
			}
			reset := func(context.Context, string) error {
				return errors.Join(tc.err, errors.New(marker))
			}
			code := runCommand(context.Background(), []string{"--reset-identity"}, &stdout, &stderr, start, reset, nil)
			if code != 1 || stdout.Len() != 0 || stderr.String() != tc.want {
				t.Fatalf("code=%d stdout=%q stderr=%q want=%q", code, stdout.String(), stderr.String(), tc.want)
			}
			if strings.Contains(stderr.String(), marker) {
				t.Fatal("reset stderr disclosed joined error cause (AB-21)")
			}
		})
	}
}

func TestAB21_CommandResetIdentityRejectsInvalidUsage(t *testing.T) {
	marker := syntheticResetMarker()
	for _, args := range [][]string{
		{"--socket", "/run/" + marker + ".sock", "--reset-identity"},
		{"--reset-identity", "--socket", "/run/" + marker + ".sock"},
		{"--socket=/run/" + marker + ".sock", "--reset-identity"},
		{"--reset-identity", "--socket=/run/" + marker + ".sock"},
		{"--reset-identity=maybe"},
		{"--reset-identity", marker},
		{"--reset-identity", "--", marker},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			start := func(context.Context, string, string, io.Writer) error {
				t.Fatal("invalid reset-identity invocation started daemon")
				return nil
			}
			reset := func(context.Context, string) error {
				t.Fatal("invalid reset-identity invocation called reset")
				return nil
			}
			code := runCommand(context.Background(), args, &stdout, &stderr, start, reset, nil)
			if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			if strings.Contains(stderr.String(), marker) {
				t.Fatal("usage error disclosed argument value (AB-21)")
			}
		})
	}
}

func TestCommandResetIdentityFalseStartsDaemonNormally(t *testing.T) {
	for _, args := range [][]string{
		{"--reset-identity=false"},
		{"--reset-identity=false", "--socket", "/run/custom/agent.sock"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			startCalls := 0
			start := func(_ context.Context, configPath, socketPath string, diagnostic io.Writer) error {
				startCalls++
				if configPath != defaultConfigPath || diagnostic != &stderr {
					t.Fatalf("unexpected daemon options: config=%q", configPath)
				}
				if len(args) > 1 && socketPath != "/run/custom/agent.sock" {
					t.Fatalf("socketPath = %q, want custom socket", socketPath)
				}
				return nil
			}
			reset := func(context.Context, string) error {
				t.Fatal("--reset-identity=false called reset")
				return nil
			}
			code := runCommand(context.Background(), args, &stdout, &stderr, start, reset, nil)
			if code != 0 || startCalls != 1 || stdout.Len() != 0 || stderr.Len() != 0 {
				t.Fatalf("code=%d startCalls=%d stdout=%q stderr=%q", code, startCalls, stdout.String(), stderr.String())
			}
		})
	}
}

func TestAB21_CommandDaemonStartErrResetIncompleteNamesFlag(t *testing.T) {
	marker := syntheticResetMarker()
	var stdout, stderr bytes.Buffer
	start := func(context.Context, string, string, io.Writer) error {
		return errors.Join(bootstrap.ErrResetIncomplete, errors.New(marker))
	}
	reset := func(context.Context, string) error {
		t.Fatal("daemon startup failure called reset")
		return nil
	}
	code := runCommand(context.Background(), nil, &stdout, &stderr, start, reset, nil)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--reset-identity") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stderr.String(), marker) {
		t.Fatal("startup error disclosed joined cause (AB-21)")
	}
}
