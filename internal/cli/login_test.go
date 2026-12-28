package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/joincode"
	"github.com/zed378/zedhub/internal/preauthkey"
)

const (
	testLoginNet = "11111111-1111-4111-8111-111111111111"
	testLoginFP  = "0123-4567-89ab-cdef-0123-4567-89ab-cdef"
)

func TestUpLogin_FlagExclusionsAndUsage(t *testing.T) {
	var helpOut bytes.Buffer
	r := Runner{Stdout: &helpOut, Stderr: io.Discard}
	if code := r.Run(context.Background(), []string{"--help"}); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	if !strings.Contains(helpOut.String(), "--login") || !strings.Contains(helpOut.String(), "management API") {
		t.Fatalf("usage missing --login or management API note: %q", helpOut.String())
	}

	for _, args := range [][]string{
		{"up", "--network", testLoginNet, "--login", "--preauth-key-stdin"},
		{"up", "--network", testLoginNet, "--login", "--preauth-key-file", "/tmp/key"},
		{"up", "--network", testLoginNet, "--login", "--abandon-pending"},
	} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			t.Fatal("excluded flags reached daemon")
			return nil, nil
		})}
		if code := r.Run(context.Background(), args); code != 2 || out.Len() != 0 {
			t.Fatalf("%v exit=%d out=%q err=%q", args, code, out.String(), errout.String())
		}
	}
}

func TestUpLogin_WaitLoopTextAndJSON(t *testing.T) {
	code, err := joincode.New()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	expires := start.Add(10 * time.Minute).Unix()
	loginReply := `{"state":"pending","pending":{"reason":"login","user_code":"` + code + `","login_origin":"https://controller.example","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":` + jsonInt(expires) + `}}`
	approvalReply := `{"state":"pending","pending":{"reason":"approval","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":` + jsonInt(start.Add(24*time.Hour).Unix()) + `}}`
	connectedReply := `{"state":"connected","nodeID":"22222222-2222-4222-8222-222222222222","networkID":"` + testLoginNet + `","addresses":["100.64.0.1/32"]}`

	for _, asJSON := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "json"}[asJSON], func(t *testing.T) {
			now := start
			var waits []time.Duration
			var newCodes []bool
			var out, errout bytes.Buffer
			call := 0
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Now:    func() time.Time { return now },
				Wait: func(_ context.Context, d time.Duration) error {
					waits = append(waits, d)
					now = now.Add(d)
					return nil
				},
				Caller: callFunc(func(_ context.Context, _ string, method string, payload any) (json.RawMessage, error) {
					if method != "up" {
						t.Fatalf("method=%q", method)
					}
					p := payload.(*UpPayload)
					if !p.Login || len(p.PreauthKey) != 0 {
						t.Fatalf("bad login payload: %+v", p)
					}
					newCodes = append(newCodes, p.NewCode)
					call++
					switch call {
					case 1, 2:
						return json.RawMessage(loginReply), nil
					case 3, 4:
						return json.RawMessage(approvalReply), nil
					default:
						return json.RawMessage(connectedReply), nil
					}
				}),
			}
			args := []string{"up", "--network", testLoginNet, "--login"}
			if asJSON {
				args = append(args, "--json")
			}
			if exit := r.Run(context.Background(), args); exit != 0 || errout.Len() != 0 {
				t.Fatalf("exit=%d stderr=%q", exit, errout.String())
			}
			wantNew := []bool{true, false, false, false, false}
			if len(newCodes) != len(wantNew) {
				t.Fatalf("calls=%d want=%d", len(newCodes), len(wantNew))
			}
			for i := range wantNew {
				if newCodes[i] != wantNew[i] {
					t.Fatalf("new_code[%d]=%t want=%t", i, newCodes[i], wantNew[i])
				}
			}
			for _, d := range waits {
				if d != enrollPollInterval {
					t.Fatalf("wait=%v want=%v", d, enrollPollInterval)
				}
			}
			if asJSON {
				lines := strings.Split(strings.TrimSpace(out.String()), "\n")
				if len(lines) != 3 {
					t.Fatalf("json lines=%d: %q", len(lines), out.String())
				}
			} else {
				want := "Sign in at https://controller.example and enter this code: " + code + "\n" +
					"Compare the fingerprint before you confirm: " + testLoginFP + "\n" +
					"The code is valid until " + time.Unix(expires, 0).UTC().Format(time.RFC3339) + ".\n" +
					"Waiting for approval by an administrator.\n" +
					"Overlay is up\n"
				if !strings.HasPrefix(out.String(), want) {
					t.Fatalf("stdout=%q want prefix=%q", out.String(), want)
				}
				if strings.Count(out.String(), "Waiting for approval by an administrator.") != 1 {
					t.Fatalf("approval line repeated: %q", out.String())
				}
			}
		})
	}
}

func TestUpLogin_RejectedAndExpiredFailWithExit5(t *testing.T) {
	for _, reason := range []string{"rejected", "expired"} {
		for _, asJSON := range []bool{false, true} {
			t.Run(reason+"/"+map[bool]string{false: "text", true: "json"}[asJSON], func(t *testing.T) {
				var out, errout bytes.Buffer
				r := Runner{
					Stdout: &out,
					Stderr: &errout,
					Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
						return json.RawMessage(`{"state":"pending","pending":{"reason":"` + reason + `","machine_fingerprint":"` + testLoginFP + `"}}`), nil
					}),
				}
				args := []string{"up", "--network", testLoginNet, "--login"}
				if asJSON {
					args = append(args, "--json")
				}
				if exit := r.Run(context.Background(), args); exit != 5 {
					t.Fatalf("exit=%d want=5 stdout=%q stderr=%q", exit, out.String(), errout.String())
				}
				if asJSON {
					if !strings.Contains(out.String(), `"reason":"`+reason+`"`) || errout.Len() != 0 {
						t.Fatalf("json out=%q err=%q", out.String(), errout.String())
					}
				} else if out.Len() != 0 || errout.Len() == 0 {
					t.Fatalf("text out=%q err=%q", out.String(), errout.String())
				}
			})
		}
	}
}

func TestUpPreAuth_ApprovalKeepsKeyAcrossPollsAndClears(t *testing.T) {
	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	wantKey := pak.WireValue()
	now := time.Unix(1800000000, 0)
	var seenKeys []string
	var lastBuf []byte
	call := 0
	var out, errout bytes.Buffer
	r := Runner{
		Stdin:  strings.NewReader(wantKey + "\n"),
		Stdout: &out,
		Stderr: &errout,
		Now:    func() time.Time { return now },
		Wait:   func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
		Caller: callFunc(func(_ context.Context, _ string, _ string, payload any) (json.RawMessage, error) {
			p := payload.(*UpPayload)
			seenKeys = append(seenKeys, string(p.PreauthKey))
			lastBuf = p.PreauthKey
			// Mimic localclient.Call wiping the per-call buffer after writing.
			p.Wipe()
			call++
			if call == 1 {
				return json.RawMessage(`{"state":"pending","pending":{"reason":"approval","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":1800003600}}`), nil
			}
			return json.RawMessage(`{"state":"connected","nodeID":"22222222-2222-4222-8222-222222222222","networkID":"` + testLoginNet + `","addresses":["100.64.0.1/32"]}`), nil
		}),
	}
	if exit := r.Run(context.Background(), []string{"up", "--network", testLoginNet, "--preauth-key-stdin"}); exit != 0 || errout.Len() != 0 {
		t.Fatalf("exit=%d stderr=%q", exit, errout.String())
	}
	if len(seenKeys) != 2 || seenKeys[0] != wantKey || seenKeys[1] != wantKey {
		t.Fatalf("approval polls did not preserve pre-auth key")
	}
	if !bytes.Equal(lastBuf, make([]byte, len(lastBuf))) {
		t.Fatal("pre-auth key buffer not cleared")
	}
	if !strings.Contains(out.String(), "Waiting for approval by an administrator.\n") {
		t.Fatalf("missing approval line: %q", out.String())
	}
}

func TestUpLogin_BusyAndTransientRetriesAndInterrupt(t *testing.T) {
	t.Run("first-call-busy-exhausts-at-40s", func(t *testing.T) {
		now := time.Unix(1800000000, 0)
		calls := 0
		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Now:    func() time.Time { return now },
			Wait:   func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
			Caller: callFunc(func(_ context.Context, _ string, _ string, payload any) (json.RawMessage, error) {
				calls++
				if !payload.(*UpPayload).NewCode {
					t.Fatal("first-call busy retry dropped new_code")
				}
				return nil, &localclient.RemoteError{Code: "BUSY"}
			}),
		}
		if exit := r.Run(context.Background(), []string{"up", "--network", testLoginNet, "--login"}); exit != 8 || calls < 2 {
			t.Fatalf("exit=%d calls=%d err=%q", exit, calls, errout.String())
		}
	})

	t.Run("transient-during-wait-recovers", func(t *testing.T) {
		code, _ := joincode.New()
		now := time.Unix(1800000000, 0)
		call := 0
		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Now:    func() time.Time { return now },
			Wait:   func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
			Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				call++
				switch call {
				case 1:
					return json.RawMessage(`{"state":"pending","pending":{"reason":"login","user_code":"` + code + `","login_origin":"https://controller.example","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":1800000600}}`), nil
				case 2:
					return nil, &localclient.RemoteError{Code: "BUSY"}
				case 3:
					return nil, &localclient.RemoteError{Code: "CONTROLLER_UNREACHABLE"}
				case 4:
					return nil, io.EOF
				default:
					return json.RawMessage(`{"state":"connected","nodeID":"22222222-2222-4222-8222-222222222222","networkID":"` + testLoginNet + `","addresses":["100.64.0.1/32"]}`), nil
				}
			}),
		}
		if exit := r.Run(context.Background(), []string{"up", "--network", testLoginNet, "--login", "--timeout", "10s"}); exit != 0 {
			t.Fatalf("exit=%d stderr=%q", exit, errout.String())
		}
	})

	t.Run("interrupt-while-waiting-tells-user", func(t *testing.T) {
		code, _ := joincode.New()
		ctx, cancel := context.WithCancel(context.Background())
		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Wait: func(context.Context, time.Duration) error {
				cancel()
				return errors.New("interrupted")
			},
			Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return json.RawMessage(`{"state":"pending","pending":{"reason":"login","user_code":"` + code + `","login_origin":"https://controller.example","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":1800000600}}`), nil
			}),
		}
		if exit := r.Run(ctx, []string{"up", "--network", testLoginNet, "--login"}); exit != 7 {
			t.Fatalf("exit=%d want=7", exit)
		}
		if !strings.Contains(errout.String(), "same command") {
			t.Fatalf("interrupt stderr missing continuation note: %q", errout.String())
		}
	})
}

func TestUpLogin_RejectsInvalidPendingNetworkText(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"non-canonical-code", `{"state":"pending","pending":{"reason":"login","user_code":"0000-1111","login_origin":"https://controller.example","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":1800000600}}`},
		{"bidi-code", `{"state":"pending","pending":{"reason":"login","user_code":"ABCD\u202eEFGH","login_origin":"https://controller.example","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":1800000600}}`},
		{"http-origin", `{"state":"pending","pending":{"reason":"login","user_code":"ABCD-EFGH","login_origin":"http://controller.example","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":1800000600}}`},
		{"origin-path", `{"state":"pending","pending":{"reason":"login","user_code":"ABCD-EFGH","login_origin":"https://controller.example/login","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":1800000600}}`},
		{"bad-fingerprint", `{"state":"pending","pending":{"reason":"login","user_code":"ABCD-EFGH","login_origin":"https://controller.example","machine_fingerprint":"BAD\u202eFP","expires_at_unix":1800000600}}`},
		{"missing-pending", `{"state":"pending"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errout bytes.Buffer
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return json.RawMessage(tc.body), nil
				}),
			}
			if exit := r.Run(context.Background(), []string{"up", "--network", testLoginNet, "--login"}); exit != 1 || out.Len() != 0 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, out.String(), errout.String())
			}
		})
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
