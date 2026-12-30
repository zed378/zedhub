package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

func useServices(t *testing.T, install func(context.Context, string) error, uninstall func(context.Context) error) {
	t.Helper()
	oldInstall, oldUninstall := installService, uninstallService
	t.Cleanup(func() { installService, uninstallService = oldInstall, oldUninstall })
	installService, uninstallService = install, uninstall
}

func noStart(t *testing.T) bootstrapRunner {
	return func(context.Context, string, string, io.Writer) error {
		t.Error("the command started the agent")
		return nil
	}
}

func TestServiceCommands(t *testing.T) {
	var calls []string
	useServices(t, func(_ context.Context, path string) error { calls = append(calls, "install "+path); return nil },
		func(context.Context) error { calls = append(calls, "uninstall"); return nil })
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--install-service"}, "install " + defaultConfigPath},
		{[]string{"--install-service", "--config", "/other.json"}, "install /other.json"},
		{[]string{"--uninstall-service"}, "uninstall"},
	} {
		calls = nil
		var stdout, stderr bytes.Buffer
		code := runWith(t.Context(), tc.args, &stdout, &stderr, noStart(t))
		if code != 0 || stdout.Len() == 0 || stderr.Len() != 0 || len(calls) != 1 || calls[0] != tc.want {
			t.Fatalf("%v: code %d, calls %v, %q %q", tc.args, code, calls, stdout.String(), stderr.String())
		}
	}
}

func TestServiceCommandUsage(t *testing.T) {
	fail := func() { t.Error("an invalid command changed the service") }
	useServices(t, func(context.Context, string) error { fail(); return nil }, func(context.Context) error { fail(); return nil })
	for _, args := range [][]string{
		{"--install-service", "--uninstall-service"}, {"--install-service", "--reset-identity"}, {"--uninstall-service", "--clear-exit"},
		{"--install-service", "--socket", "x"}, {"--uninstall-service", "--config", "x"}, {"--install-service", "--config="},
	} {
		var stdout, stderr bytes.Buffer
		if code := runWith(t.Context(), args, &stdout, &stderr, noStart(t)); code != 2 || stdout.Len() != 0 {
			t.Errorf("%v: code %d, %q", args, code, stdout.String())
		}
	}
}

func TestAB21_ServiceErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{bootstrap.ErrUnsupported, "unsupported operating system"}, {bootstrap.ErrConfig, "invalid agent configuration"},
		{errProgram, errProgram.Error()}, {errDriver, errDriver.Error()}, {errDenied, errDenied.Error()}, {errInstalled, errInstalled.Error()},
		{errNotInstalled, errNotInstalled.Error()}, {errBusy, errBusy.Error()}, {errDNSRule, errDNSRule.Error()},
		{errors.New("other"), "refused the change"},
	} {
		err := errors.Join(tc.err, errors.New("SYNTHETIC_ERROR_MARKER"))
		useServices(t, func(context.Context, string) error { return err }, func(context.Context) error { return err })
		for _, arg := range []string{"--install-service", "--uninstall-service"} {
			var stdout, stderr bytes.Buffer
			code := runWith(t.Context(), []string{arg}, &stdout, &stderr, noStart(t))
			if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), "MARKER") {
				t.Errorf("%s: code %d, %q", arg, code, stderr.String())
			}
		}
	}
}

func TestServiceUnsupported(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("the real commands would change this computer")
	}
	if !errors.Is(platformInstall(t.Context(), ""), bootstrap.ErrUnsupported) || !errors.Is(platformUninstall(t.Context()), bootstrap.ErrUnsupported) {
		t.Fatal("a service on a system without support")
	}
}

func TestServiceInstallationMessage(t *testing.T) {
	useServices(t, func(context.Context, string) error { return nil }, func(context.Context) error { return nil })
	var stdout, stderr bytes.Buffer
	if code := runInstall(t.Context(), defaultConfigPath, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), platformServiceText.installed) {
		t.Fatalf("installation message = %q", stdout.String())
	}
	if runtime.GOOS == "darwin" && (strings.Contains(stdout.String(), "sc.exe") || strings.Contains(errProgram.Error(), "Program Files")) {
		t.Fatalf("Windows instructions on macOS: %q, %v", stdout.String(), errProgram)
	}
}

func TestUninstallRestoresDNSWhenServiceMissing(t *testing.T) {
	for _, removeErr := range []error{nil, errNotInstalled, errBusy, errDenied} {
		var calls []string
		got := uninstallAndRestore(t.Context(), func(context.Context) error {
			calls = append(calls, "remove")
			return removeErr
		}, func(context.Context) error {
			calls = append(calls, "restore")
			return nil
		})
		wantCalls := 1
		if removeErr == nil || errors.Is(removeErr, errNotInstalled) {
			wantCalls = 2
		}
		if got != removeErr || len(calls) != wantCalls || calls[0] != "remove" || wantCalls == 2 && calls[1] != "restore" {
			t.Fatalf("remove %v: got %v, calls %v", removeErr, got, calls)
		}
	}
}

func TestAB21_UninstallDNSFailure(t *testing.T) {
	for _, removeErr := range []error{nil, errNotInstalled} {
		err := uninstallAndRestore(t.Context(), func(context.Context) error { return removeErr }, func(context.Context) error {
			return errors.New("SYNTHETIC_ERROR_MARKER")
		})
		if err != errDNSRule || strings.Contains(err.Error(), "MARKER") {
			t.Fatalf("error = %v", err)
		}
	}
}
