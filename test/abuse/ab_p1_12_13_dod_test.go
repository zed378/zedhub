package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/diag"
)

// AB-21/P1-12: moving Wipe to the success branch would retain credentials
// after a rejected enrollment, a deadline or a malformed daemon response.
func TestAB21_P112DoD_EnrollmentBufferWipedOnEveryOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		err            error
		exit           int
	}{
		{"success", `{"state":"connected"}`, nil, 0},
		{"rejected", "", &localclient.RemoteError{Code: "ENROLLMENT_FAILED"}, 5},
		{"denied", "", &localclient.RemoteError{Code: "PERMISSION_DENIED"}, 3},
		{"deadline", "", context.DeadlineExceeded, 7},
		{"malformed", `{"state":"SYNTHETIC_CREDENTIAL"}`, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, machine := range []bool{false, true} {
				key := "zhpa_" + strings.Repeat("A", 43)
				var borrowed []byte
				var stdout, stderr bytes.Buffer
				runner := cli.Runner{Stdin: strings.NewReader(key + "\n"), Stdout: &stdout, Stderr: &stderr,
					Caller: cliCaller(func(_ context.Context, _, method string, payload any) (json.RawMessage, error) {
						up, ok := payload.(*cli.UpPayload)
						if !ok || method != "up" || string(up.PreauthKey) != key {
							t.Fatal("protected credential handoff missing")
						}
						borrowed = up.PreauthKey
						return json.RawMessage(tc.response), tc.err
					})}
				args := []string{"up", "--preauth-key-stdin"}
				if machine {
					args = append(args, "--json")
				}
				if got := runner.Run(context.Background(), args); got != tc.exit {
					t.Fatalf("exit=%d, want %d", got, tc.exit)
				}
				if len(borrowed) != len(key) || !bytes.Equal(borrowed, make([]byte, len(key))) {
					t.Fatal("credential buffer survived command completion")
				}
				if strings.Contains(stdout.String()+stderr.String(), key) ||
					diag.ScanForSecretPatterns(context.Background(), &stdout) != nil || diag.ScanForSecretPatterns(context.Background(), &stderr) != nil {
					t.Fatal("command output disclosed a credential")
				}
				if tc.exit != 0 && stdout.Len() != 0 {
					t.Fatal("failed enrollment printed success data")
				}
			}
		})
	}
}

// AB-21/P1-12: the renderer must preserve actual partial/no-reply counts,
// refuse impossible summaries, and name only the path that the agent reported (ADR-191).
func TestAB21_P112DoD_PingReportsObservedCountsOnly(t *testing.T) {
	for _, tc := range []struct {
		name, response, counts, header string
		exit                           int
	}{
		{"partial", `{"transmitted":4,"received":1,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3}`, "4 probes transmitted, 1 replies matched", "PING 100.64.0.2:\n", 0},
		{"relayed", `{"transmitted":4,"received":1,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3,"path":"relay"}`, "4 probes transmitted, 1 replies matched", "PING 100.64.0.2 via relayed WireGuard:\n", 0},
		{"none", `{"transmitted":4,"received":0,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0}`, "4 probes transmitted, 0 replies matched", "PING 100.64.0.2:\n", 6},
		{"impossible", `{"transmitted":4,"received":5,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3}`, "", "", 1},
		{"unknown-field", `{"transmitted":4,"received":1,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3,"detail":"SYNTHETIC_CREDENTIAL"}`, "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, machine := range []bool{false, true} {
				var stdout, stderr bytes.Buffer
				runner := cli.Runner{Stdout: &stdout, Stderr: &stderr,
					Caller: cliCaller(func(context.Context, string, string, any) (json.RawMessage, error) {
						return json.RawMessage(tc.response), nil
					})}
				args := []string{"ping", "100.64.0.2", "--count", "4"}
				if machine {
					args = append(args, "--json")
				}
				if got := runner.Run(context.Background(), args); got != tc.exit {
					t.Fatalf("exit=%d, want %d", got, tc.exit)
				}
				if tc.counts == "" {
					if stdout.Len() != 0 || stderr.Len() == 0 {
						t.Fatal("malformed ping result produced success data")
					}
				} else if machine {
					var got, want map[string]any
					if json.Unmarshal(stdout.Bytes(), &got) != nil || json.Unmarshal([]byte(tc.response), &want) != nil ||
						len(got) != len(want) || got["path"] != want["path"] || got["transmitted"] != want["transmitted"] || got["received"] != want["received"] {
						t.Fatal("JSON ping changed observed counts")
					}
				} else if !strings.HasPrefix(stdout.String(), tc.header) || !strings.Contains(stdout.String(), tc.counts) {
					t.Fatal("text ping changed counts or the reported path")
				}
				if diag.ScanForSecretPatterns(context.Background(), &stdout) != nil || diag.ScanForSecretPatterns(context.Background(), &stderr) != nil {
					t.Fatal("ping disclosed diagnostic input")
				}
			}
		})
	}
}
