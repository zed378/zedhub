package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/cli/localclient"
)

// P1-12 section 11/AB-20/AB-21: wrapping local causes must retain shell exit
// semantics without exposing dependency diagnostics or socket paths.
func TestCLILocalErrorExitContract(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		exit    int
		message string
	}{
		{"access", syscall.EACCES, 3, "permission denied accessing local agent socket (requires root or configured operator group)"},
		{"permission", syscall.EPERM, 3, "permission denied accessing local agent socket (requires root or configured operator group)"},
		{"missing-socket", syscall.ENOENT, 4, "zedhubd is not reachable at the local agent socket (is zedhubd running?)"},
		{"refused", syscall.ECONNREFUSED, 4, "zedhubd is not reachable at the local agent socket (is zedhubd running?)"},
		{"cancelled", context.Canceled, 7, "operation timed out or was cancelled"},
		{"deadline", context.DeadlineExceeded, 7, "operation timed out or was cancelled"},
		{"network-timeout", &net.DNSError{Err: "SYNTHETIC_SECRET_timeout", IsTimeout: true}, 7, "operation timed out"},
		{"protocol", localclient.ErrProtocol, 1, "invalid daemon response or local protocol version mismatch"},
		{"eof", io.EOF, 1, "local agent operation failed; check daemon availability and protocol compatibility"},
		{"unexpected", errors.New("SYNTHETIC_SECRET_dependency"), 1, "local agent operation failed; check daemon availability and protocol compatibility"},
	} {
		for _, wrapped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/wrapped=%t", tc.name, wrapped), func(t *testing.T) {
				cause := tc.err
				if wrapped {
					cause = &net.OpError{Op: "dial", Net: "unix", Err: &os.PathError{Op: "connect", Path: "SYNTHETIC_SECRET_socket", Err: cause}}
				}
				for _, machine := range []bool{false, true} {
					var out, stderr bytes.Buffer
					r := Runner{Stdout: &out, Stderr: &stderr, Caller: localclient.Client{DialContext: func(context.Context, string, string) (net.Conn, error) {
						return nil, cause
					}}}
					args := []string{"status"}
					if machine {
						args = append(args, "--json")
					}
					if got := r.Run(context.Background(), args); got != tc.exit {
						t.Fatalf("exit=%d want=%d", got, tc.exit)
					}
					if out.Len() != 0 || stderr.String() != "zedhub status: "+tc.message+"\n" {
						t.Fatal("local failure did not produce only its fixed diagnostic on stderr")
					}
				}
			})
		}
	}
}

// P1-12 section 11/ADR-117: usage and protected-input failures are local exit
// 2 outcomes; cancellation while reading a key remains exit 7 (AB-21).
func TestCLILocalInputExitContract(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      []string
		cancelled bool
		exit      int
		stderr    string
	}{
		{"unknown-command", []string{"SYNTHETIC_SECRET_command"}, false, 2, "zedhub command: invalid command flag or argument\n"},
		{"unknown-flag", []string{"status", "--SYNTHETIC_SECRET_flag"}, false, 2, "zedhub command: flag provided but not defined; use --help\n"},
		{"invalid-timeout", []string{"status", "--timeout=0"}, false, 2, "zedhub status: invalid command flag or argument\n"},
		{"raw-key", []string{"up", "--preauth-" + "key=" + "SYNTHETIC_SECRET_key"}, false, 2, "zedhub command: use --preauth-key-file or --preauth-key-stdin; raw pre-auth key flags are forbidden\n"},
		{"netcheck-extra-arg", []string{"netcheck", "extra"}, false, 2, "zedhub netcheck: invalid command flag or argument\n"},
		{"abandon-needs-key", []string{"up", "--abandon-pending"}, false, 2, "zedhub up: --abandon-pending requires --preauth-key-file or --preauth-key-stdin\n"},
		{"invalid-secret", []string{"up", "--preauth-key-stdin"}, false, 2, "zedhub up: use a protected regular pre-auth key file or --preauth-key-stdin (maximum 4096 input bytes)\n"},
		{"cancelled-secret", []string{"up", "--preauth-key-stdin"}, true, 7, "zedhub up: operation timed out or was cancelled\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			var out, stderr bytes.Buffer
			r := Runner{Stdin: strings.NewReader("SYNTHETIC_SECRET_invalid"), Stdout: &out, Stderr: &stderr, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				t.Fatal("invalid or cancelled input reached the daemon")
				return nil, nil
			})}
			if got := r.Run(ctx, tc.args); got != tc.exit {
				t.Fatalf("exit=%d want=%d", got, tc.exit)
			}
			if out.Len() != 0 || stderr.String() != tc.stderr {
				t.Fatal("input failure did not produce only its fixed diagnostic on stderr")
			}
		})
	}
}

// P1-12 section 11/ADR-099: successful socket replies still determine the
// shell outcome from the lifecycle state or matched echo replies.
func TestCLIResultExitContract(t *testing.T) {
	for _, tc := range []struct {
		name, method, payload string
		exit                  int
		message               string
	}{
		{"connected", "up", `{"state":"connected"}`, 0, ""},
		{"offline-lease", "up", `{"state":"offline-lease"}`, 0, ""},
		{"idempotent-down", "down", `{"state":"down"}`, 0, ""},
		{"echo-reply", "ping", `{"transmitted":4,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`, 0, ""},
		{"no-echo-reply", "ping", `{"transmitted":4,"received":0,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0}`, 6, ""},
		{"invalid-status", "status", `{"state":"SYNTHETIC_SECRET_state"}`, 1, "invalid daemon status response"},
		{"invalid-ping", "ping", `{"received":0}`, 1, "invalid daemon ping response"},
		{"invalid-up", "up", `{"state":"SYNTHETIC_SECRET_state"}`, 1, "invalid daemon response"},
		{"netcheck-ok", "netcheck", validNetcheckJSON(), 0, ""},
		{"invalid-netcheck", "netcheck", `{"udp":"SYNTHETIC_SECRET_udp"}`, 1, "invalid daemon netcheck response"},
		{"unconfirmed-up", "up", `{"state":"connecting"}`, 1, "daemon did not confirm overlay activation"},
		{"unconfirmed-down", "down", `{"state":"connected"}`, 1, "daemon did not confirm overlay down"},
	} {
		for _, machine := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%t", tc.name, machine), func(t *testing.T) {
				var out, stderr bytes.Buffer
				r := Runner{Stdout: &out, Stderr: &stderr, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return json.RawMessage(tc.payload), nil
				})}
				args := []string{tc.method}
				if tc.method == "ping" {
					args = append(args, "node-B")
				}
				if machine {
					args = append(args, "--json")
				}
				if got := r.Run(context.Background(), args); got != tc.exit {
					t.Fatalf("exit=%d want=%d", got, tc.exit)
				}
				if tc.message != "" {
					if out.Len() != 0 || stderr.String() != "zedhub "+tc.method+": "+tc.message+"\n" {
						t.Fatal("invalid result did not produce only its fixed diagnostic on stderr")
					}
				} else if out.Len() == 0 || stderr.Len() != 0 {
					t.Fatal("completed operation did not produce only its result on stdout")
				}
			})
		}
	}
	for _, state := range []string{"disabled", "expired", "removed"} {
		for _, method := range []string{"up", "status"} {
			for _, machine := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/json=%t", state, method, machine), func(t *testing.T) {
					var out, stderr bytes.Buffer
					r := Runner{Stdout: &out, Stderr: &stderr, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
						return json.RawMessage(`{"state":"` + state + `","controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`), nil
					})}
					args := []string{method}
					if machine {
						args = append(args, "--json")
					}
					if got := r.Run(context.Background(), args); got != 5 {
						t.Fatalf("exit=%d want=5", got)
					}
					if out.Len() == 0 || stderr.Len() != 0 || strings.Contains(out.String(), "Overlay is up") {
						t.Fatal("inactive node result incorrectly reported activation or omitted its state")
					}
				})
			}
		}
	}
}

type shortOutputWriter struct{}

func (shortOutputWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestCLIShortOutputExitContract(t *testing.T) {
	for _, arg := range []string{"--version", "--invalid-option"} {
		r := Runner{Stdout: shortOutputWriter{}, Stderr: shortOutputWriter{}}
		if got := r.Run(context.Background(), []string{arg}); got != 1 {
			t.Errorf("%s with truncated output: exit=%d want=1", arg, got)
		}
	}
}

type exitContractFailWriter struct{}

func (exitContractFailWriter) Write([]byte) (int, error) {
	return 0, errors.New("SYNTHETIC_SECRET_write_error")
}

// P1-12 section 11: a failed result or diagnostic write is exit 1, even if
// the underlying command would otherwise return success, exit 5, or exit 6.
func TestCLIOutputFailureExitContract(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		payload string
		err     error
	}{
		{"usage", nil, "", nil},
		{"help", []string{"--help"}, "", nil},
		{"version", []string{"--version"}, "", nil},
		{"invalid-input", []string{"SYNTHETIC_SECRET_command"}, "", nil},
		{"remote-failure", []string{"up"}, "", &localclient.RemoteError{Code: "ENROLLMENT_FAILED"}},
		{"up", []string{"up"}, `{"state":"connected"}`, nil},
		{"inactive", []string{"up"}, `{"state":"disabled"}`, nil},
		{"down", []string{"down"}, `{"state":"down"}`, nil},
		{"ping", []string{"ping", "node-B"}, `{"transmitted":4,"received":0,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0}`, nil},
		{"json", []string{"down", "--json"}, `{"state":"down"}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Runner{Stdout: exitContractFailWriter{}, Stderr: exitContractFailWriter{}, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return json.RawMessage(tc.payload), tc.err
			})}
			if got := r.Run(context.Background(), tc.args); got != 1 {
				t.Fatalf("exit=%d want=1", got)
			}
		})
	}
}
