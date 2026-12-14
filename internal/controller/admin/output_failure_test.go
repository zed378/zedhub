package admin_test

import (
	"bytes"
	"io"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
)

type failedOutput struct {
	calls int
	err   error
}

func (w *failedOutput) Write(p []byte) (int, error) {
	w.calls++
	return len(p) / 2, w.err
}

func TestAdminBootstrapOutputFailureAfterCommit(t *testing.T) {
	args := []string{"admin", "bootstrap", "--db", initTestDB(t)}
	opts := testOpts(0)
	var diagnostic bytes.Buffer
	out := &failedOutput{err: syscall.ENOSPC}
	code := admin.RunWithOptions(t.Context(), args, out, &diagnostic, "test", opts)
	if code != admin.ExitError || out.calls != 1 || diagnostic.String() != "error: controller operation failed\n" {
		t.Errorf("output failure exit=%d writes=%d, want one write and fixed failure diagnostic", code, out.calls)
	}
	if code := admin.RunWithOptions(t.Context(), args, io.Discard, io.Discard, "test", opts); code != admin.ExitConflict {
		t.Fatalf("repeat bootstrap exit=%d, want committed installation conflict", code)
	}
}

func TestAdminShortOutputStopsAfterFirstWrite(t *testing.T) {
	for _, args := range [][]string{nil, {"--help"}, {"--version"}, {"admin", "--help"}} {
		out := new(failedOutput)
		code := admin.RunWithOptions(t.Context(), args, out, io.Discard, "test", testOpts(0))
		if code != admin.ExitError || out.calls != 1 {
			t.Errorf("%v short output exit=%d writes=%d, want failure after one write", args, code, out.calls)
		}
	}
}
