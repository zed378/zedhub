package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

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
		{[]string{"ping", "B", "--ipv4", "--ipv6"}, 2, ""},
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
					return json.RawMessage(`{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`), nil
				}
				if m == "status" {
					return json.RawMessage(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[]}`), nil
				}
				return json.RawMessage(`{"state":"connected","nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"]}`), nil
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
		{&localclient.RemoteError{Code: "BUSY"}, 8},
		{errors.New("SYNTHETIC_SECRET_error"), 1},
	} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return nil, tc.err })}
		if got := r.Run(context.Background(), []string{"status"}); got != tc.code {
			t.Errorf("%T: got %d want %d", tc.err, got, tc.code)
		}
		if err := diag.ScanForSecretPatterns(context.Background(), &errout); err != nil {
			t.Fatal(err)
		}
	}
}

// ADR-152: scripts rely on one code for every command and output mode.
func TestADR152_BusyExitCodeForEveryCommand(t *testing.T) {
	busy := fmt.Errorf("wrapped: %w", &localclient.RemoteError{Code: "BUSY"})
	for _, args := range [][]string{{"up"}, {"down"}, {"status"}, {"ping", "node-A"}} {
		for _, mode := range []string{"", "--json"} {
			full := slices.Clone(args)
			if mode != "" {
				full = append(full, mode)
			}
			var out, errout bytes.Buffer
			r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return nil, busy })}
			if got := r.Run(context.Background(), full); got != 8 {
				t.Errorf("%v: exit %d, want 8", full, got)
			}
			if out.Len() != 0 || !strings.Contains(errout.String(), "daemon is busy with another operation; try again") {
				t.Errorf("%v: stdout %q, stderr %q", full, &out, &errout)
			}
		}
	}
}

func TestAgentOutputRedactionAndLifecycle(t *testing.T) {
	for _, mode := range []string{"", "--json"} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"disabled","controllerConnected":false,"nodeID":"SYNTHETIC_SECRET_node","networkID":"net-A","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`), nil
		})}
		args := []string{"status"}
		if mode != "" {
			args = append(args, mode)
		}
		if got := r.Run(context.Background(), args); got != 5 {
			t.Fatalf("disabled=%d", got)
		}
		if err := diag.ScanForSecretPatterns(context.Background(), &out); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPingNoRepliesAndCancelled(t *testing.T) {
	var out, errout bytes.Buffer
	r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
		return json.RawMessage(`{"transmitted":4,"received":0,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0}`), nil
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

func TestPingFamilyDefaultsToIPv4AndAllowsIPv6(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"default", []string{"ping", "node-B"}, "ipv4"},
		{"ipv4", []string{"ping", "node-B", "--ipv4"}, "ipv4"},
		{"ipv6", []string{"ping", "node-B", "--ipv6"}, "ipv6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errout bytes.Buffer
			called := false
			r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(_ context.Context, _ string, method string, payload any) (json.RawMessage, error) {
				called = true
				if method != "ping" {
					t.Fatalf("method=%q", method)
				}
				encoded, err := json.Marshal(payload)
				if err != nil {
					t.Fatal("could not encode ping request")
				}
				var request map[string]any
				if json.Unmarshal(encoded, &request) != nil || request["family"] != tc.want {
					t.Fatalf("ping family missing or incorrect: %s", encoded)
				}
				return json.RawMessage(`{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`), nil
			})}
			if code := r.Run(context.Background(), tc.args); code != 0 || !called {
				t.Fatalf("code=%d called=%v stderr=%s", code, called, errout.String())
			}
		})
	}
}

func TestADR099_CLIStatusAndPingJSONFields(t *testing.T) {
	t.Run("status", func(t *testing.T) {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":1796428700}]}`), nil
		})}
		if code := r.Run(context.Background(), []string{"status", "--json"}); code != 0 {
			t.Fatalf("status=%d stderr=%s", code, errout.String())
		}
		want := `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":1796428700}]}` + "\n"
		var gotJSON, wantJSON any
		if json.Unmarshal(out.Bytes(), &gotJSON) != nil || json.Unmarshal([]byte(want), &wantJSON) != nil || !reflect.DeepEqual(gotJSON, wantJSON) {
			t.Fatalf("status JSON=%s", out.String())
		}
	})

	t.Run("abandoning", func(t *testing.T) {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"abandoning","abandoning":true,"controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`), nil
		})}
		if code := r.Run(context.Background(), []string{"status"}); code != 0 {
			t.Fatalf("status=%d stderr=%s", code, errout.String())
		}
		if !strings.Contains(out.String(), "State: abandoning") {
			t.Fatalf("status output=%q", out.String())
		}
	})

	t.Run("ping", func(t *testing.T) {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"transmitted":4,"received":3,"rttMinMs":1.25,"rttAvgMs":2.5,"rttMaxMs":4.75}`), nil
		})}
		if code := r.Run(context.Background(), []string{"ping", "node-B", "--json"}); code != 0 {
			t.Fatalf("ping=%d stderr=%s", code, errout.String())
		}
		want := `{"transmitted":4,"received":3,"rttMinMs":1.25,"rttAvgMs":2.5,"rttMaxMs":4.75}` + "\n"
		var gotJSON, wantJSON any
		if json.Unmarshal(out.Bytes(), &gotJSON) != nil || json.Unmarshal([]byte(want), &wantJSON) != nil || !reflect.DeepEqual(gotJSON, wantJSON) {
			t.Fatalf("ping JSON=%s", out.String())
		}
	})
}

// ADR-151: down waits out both ADR-145 shutdown budgets unless told otherwise.
func TestDefaultCommandTimeouts(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want time.Duration
	}{
		{[]string{"down"}, 25 * time.Second},
		{[]string{"down", "--timeout", "3s"}, 3 * time.Second},
		{[]string{"status"}, 10 * time.Second},
		{[]string{"ping", "100.64.0.3"}, 60 * time.Second},
	} {
		c, err := parseCommand(tc.args)
		if err != nil || c.timeout != tc.want {
			t.Errorf("%v timeout = %v, %v; want %v", tc.args, c.timeout, err, tc.want)
		}
	}
}
