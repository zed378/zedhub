package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/diag"
)

type callFunc func(context.Context, string, string, any) (json.RawMessage, error)

func (f callFunc) Call(ctx context.Context, socket, method string, p any) (json.RawMessage, error) {
	return f(ctx, socket, method, p)
}

func TestAgentCommandsAndFlags(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		code   int
		method string
	}{
		{[]string{"status"}, 0, "status"}, {[]string{"down"}, 0, "down"},
		{[]string{"--json", "--socket", "/tmp/test.sock", "up"}, 0, "up"},
		{[]string{"ping", "node-B", "--count", "1", "--probe-timeout", "100ms"}, 0, "ping"},
		{[]string{"ping"}, 2, ""}, {[]string{"ping", "B", "--count", "21"}, 2, ""},
		{[]string{"ping", "B", "--probe-timeout", "99ms"}, 2, ""},
		{[]string{"status", "--count", "1"}, 2, ""}, {[]string{"down", "extra"}, 2, ""},
		{[]string{"status", "--timeout", "61s"}, 2, ""}, {[]string{"netcheck"}, 2, ""},
		{[]string{"up", "--controller", "http://example.invalid"}, 2, ""},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var out, errout bytes.Buffer
			called := ""
			r := Runner{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errout, Caller: callFunc(func(_ context.Context, _ string, m string, p any) (json.RawMessage, error) {
				called = m

				if m == "down" {
					return json.RawMessage(`{"state":"down"}`), nil
				}
				if m == "ping" {
					return json.RawMessage(`{"transmitted":1,"received":1,"probes":[{"seq":1,"peer_ip":"100.64.0.3","rtt_ns":1000000,"transport":"direct","status":"ok"}]}`), nil
				}
				return json.RawMessage(`{"state":"connected","node_id":"node-A","network_id":"net-A","addresses":["100.64.0.2/32"]}`), nil
			})}
			if got := r.Run(context.Background(), tc.args); got != tc.code {
				t.Fatalf("code=%d want=%d stderr=%s", got, tc.code, &errout)
			}
			if called != tc.method {
				t.Fatalf("method=%q want=%q", called, tc.method)
			}
		})
	}
}

func TestAgentExitCodes(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{syscall.EACCES, 3}, {syscall.EPERM, 3}, {syscall.ENOENT, 4}, {syscall.ECONNREFUSED, 4},
		{context.Canceled, 7}, {context.DeadlineExceeded, 7}, {io.EOF, 1},
		{&localclient.RemoteError{Code: "PERMISSION_DENIED"}, 3},
		{&localclient.RemoteError{Code: "INVALID_ARGUMENT"}, 2},
		{&localclient.RemoteError{Code: "UNIMPLEMENTED"}, 2},
		{&localclient.RemoteError{Code: "NOT_ENROLLED"}, 5},
		{&localclient.RemoteError{Code: "ENROLLMENT_FAILED"}, 5},
		{&localclient.RemoteError{Code: "CONTROLLER_UNREACHABLE"}, 4},
		{&localclient.RemoteError{Code: "PEER_NOT_FOUND"}, 6},
		{&localclient.RemoteError{Code: "POLICY_DENIED"}, 6},
		{&localclient.RemoteError{Code: "GATE_CLOSED"}, 1},
		{&localclient.RemoteError{Code: "TIMEOUT"}, 7},
		{errors.New("SYNTHETIC_SECRET_error"), 1},
	} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return nil, tc.err })}
		if got := r.Run(context.Background(), []string{"status"}); got != tc.code {
			t.Errorf("%T: got %d want %d", tc.err, got, tc.code)
		}
		if err := diag.ScanForSecretPatterns(&errout); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAgentOutputRedactionAndLifecycle(t *testing.T) {
	for _, mode := range []string{"", "--json"} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"disabled","node_id":"SYNTHETIC_SECRET_node"}`), nil
		})}
		args := []string{"status"}
		if mode != "" {
			args = append(args, mode)
		}
		if got := r.Run(context.Background(), args); got != 5 {
			t.Fatalf("disabled=%d", got)
		}
		if err := diag.ScanForSecretPatterns(&out); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPingNoRepliesAndCancelled(t *testing.T) {
	var out, errout bytes.Buffer
	r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
		return json.RawMessage(`{"transmitted":4,"received":0,"probes":[]}`), nil
	})}
	if got := r.Run(context.Background(), []string{"ping", "B"}); got != 6 {
		t.Fatalf("no replies=%d", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.Caller = callFunc(func(ctx context.Context, _ string, _ string, _ any) (json.RawMessage, error) { return nil, ctx.Err() })
	if got := r.Run(ctx, []string{"status"}); got != 7 {
		t.Fatalf("cancelled=%d", got)
	}
}
