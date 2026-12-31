package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/update"
	"github.com/zed378/zedhub/internal/update/install"
)

func useUpdate(t *testing.T, fn func(context.Context, install.Options) error) {
	t.Helper()
	old := updateRunner
	t.Cleanup(func() { updateRunner = old })
	updateRunner = fn
}

// Catches: broken --update flag wiring or failing to pass source and socket path.
func TestUpdateCommand(t *testing.T) {
	var got install.Options
	useUpdate(t, func(_ context.Context, opts install.Options) error {
		got = opts
		return nil
	})
	var stdout, stderr bytes.Buffer
	code := runWith(t.Context(), []string{"--update", "https://example.test/rel/", "--socket", "/tmp/test.sock"}, &stdout, &stderr, noStart(t))
	if code != 0 || stderr.Len() != 0 || got.Source != "https://example.test/rel/" || got.SocketPath != "/tmp/test.sock" {
		t.Fatalf("code %d, got %+v, stdout %q, stderr %q", code, got, stdout.String(), stderr.String())
	}
}

// Catches: accepting --update with incompatible flags or an empty source.
func TestUpdateCommandUsage(t *testing.T) {
	useUpdate(t, func(context.Context, install.Options) error {
		t.Error("invalid command invoked updateRunner")
		return nil
	})
	for _, args := range [][]string{
		{"--update="},
		{"--update", "https://example.test/rel/", "--config", "/etc/zedhub/agent.json"},
		{"--update", "https://example.test/rel/", "--reset-identity"},
		{"--update", "https://example.test/rel/", "--install-service"},
		{"--update", "https://example.test/rel/", "--uninstall-service"},
		{"--update", "https://example.test/rel/", "--clear-exit"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runWith(t.Context(), args, &stdout, &stderr, noStart(t)); code != 2 || stdout.Len() != 0 {
			t.Errorf("%v: code %d, stdout %q", args, code, stdout.String())
		}
	}
}

// Catches: leaking raw tokens, URL queries, or internal error strings through stderr (AB-21).
func TestAB21_UpdateErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{install.ErrUnsupported, "Linux tarball"},
		{install.ErrNotRoot, "root privileges"},
		{install.ErrBusy, "already running"},
		{errors.Join(install.ErrPackageManaged, errors.New("deb (upgrade with apt)")), "apt"},
		{errors.Join(install.ErrPackageManaged, errors.New("rpm (upgrade with dnf or rpm)")), "dnf"},
		{update.ErrNoReleaseIdentity, "no release signer identity"},
		{install.ErrInsecureSource, "https source"},
		{install.ErrRedirectRefused, "redirect"},
		{install.ErrSymlink, "symbolic link"},
		{install.ErrRestartFailed, "previous version is back"},
		{install.ErrHealthCheck, "new version after restart"},
		{errors.Join(install.ErrHealthCheck, install.ErrRollbackFailed), "rollback failed"},
		{install.ErrInterrupted, "run the command again"},
		{install.ErrUnsafeTarget, "writable by root only"},
		{errors.New("other"), "update failed"},
	} {
		err := errors.Join(tc.err, errors.New("SYNTHETIC_SECRET_MARKER"))
		useUpdate(t, func(context.Context, install.Options) error { return err })
		var stdout, stderr bytes.Buffer
		code := runWith(t.Context(), []string{"--update", "https://example.test/rel/?token=SYNTHETIC_QUERY_MARKER"}, &stdout, &stderr, noStart(t))
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), "MARKER") {
			t.Errorf("%v: code %d, stderr %q", tc.err, code, stderr.String())
		}
	}
}
