package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/joincode"
	"github.com/zed378/zedhub/internal/preauthkey"
)

func TestUpReauth_FlagExclusionsAndUsage(t *testing.T) {
	var helpOut bytes.Buffer
	r := Runner{Stdout: &helpOut, Stderr: io.Discard}
	if code := r.Run(context.Background(), []string{"--help"}); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	for _, want := range []string{"--reauth", "--rotate-key"} {
		if !strings.Contains(helpOut.String(), want) {
			t.Fatalf("usage missing %s: %q", want, helpOut.String())
		}
	}

	for _, args := range [][]string{
		{"up", "--reauth", "--rotate-key"},
		{"up", "--reauth", "--controller", "controller.example"},
		{"up", "--reauth", "--network", testLoginNet},
		{"up", "--reauth", "--abandon-pending"},
		{"up", "--reauth", "--login", "--preauth-key-stdin"},
		{"up", "--reauth", "--login", "--preauth-key-file", "/tmp/key"},
		{"up", "--reauth", "--preauth-key-stdin", "--preauth-key-file", "/tmp/key"},
		{"up", "--rotate-key", "--login"},
		{"up", "--rotate-key", "--preauth-key-stdin"},
		{"up", "--rotate-key", "--preauth-key-file", "/tmp/key"},
		{"up", "--rotate-key", "--controller", "controller.example"},
		{"up", "--rotate-key", "--network", testLoginNet},
		{"up", "--rotate-key", "--abandon-pending"},
		{"status", "--reauth"},
		{"down", "--rotate-key"},
		{"ping", "peer", "--reauth"},
		{"up", "--reauth=SYNTHETIC_SECRET_bad"},
	} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			t.Fatal("excluded flags reached daemon")
			return nil, nil
		})}
		if code := r.Run(context.Background(), args); code != 2 || out.Len() != 0 {
			t.Fatalf("%v exit=%d out=%q err=%q", args, code, out.String(), errout.String())
		}
		if strings.Contains(errout.String(), "SYNTHETIC_SECRET_bad") {
			t.Fatalf("%v echoed flag value: %q", args, errout.String())
		}
	}
}

func TestUpReauth_LoginPollingNewCodeOnlyFirstCall(t *testing.T) {
	code, err := joincode.New()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	expires := start.Add(10 * time.Minute).Unix()
	loginReply := `{"state":"pending","pending":{"reason":"login","user_code":"` + code + `","login_origin":"https://controller.example","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":` + jsonInt(expires) + `}}`
	approvalReply := `{"state":"pending","pending":{"reason":"approval","machine_fingerprint":"` + testLoginFP + `","expires_at_unix":` + jsonInt(start.Add(24*time.Hour).Unix()) + `}}`
	doneReply := `{"state":"connected","nodeID":"22222222-2222-4222-8222-222222222222","networkID":"` + testLoginNet + `","addresses":["100.64.0.1/32"],"restarting":true}`

	for _, base := range [][]string{{"up", "--reauth"}, {"up", "--reauth", "--login"}} {
		for _, asJSON := range []bool{false, true} {
			name := strings.Join(base[1:], "-") + "/" + map[bool]string{false: "text", true: "json"}[asJSON]
			t.Run(name, func(t *testing.T) {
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
						if !p.Reauth || !p.Login || p.RotateKey || p.NetworkID != "" || p.ControllerURL != "" || len(p.PreauthKey) != 0 {
							t.Fatalf("unexpected reauth login payload: %+v", p)
						}
						b, err := json.Marshal(p)
						if err != nil {
							t.Fatal(err)
						}
						var wire map[string]any
						if err := json.Unmarshal(b, &wire); err != nil {
							t.Fatal(err)
						}
						if wire["reauth"] != true || wire["login"] != true {
							t.Fatalf("wire missing reauth/login: %s", b)
						}
						newCodes = append(newCodes, wire["new_code"] == true)
						call++
						switch call {
						case 1, 2:
							return json.RawMessage(loginReply), nil
						case 3, 4:
							return json.RawMessage(approvalReply), nil
						default:
							return json.RawMessage(doneReply), nil
						}
					}),
				}
				args := append([]string{}, base...)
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
					if len(lines) != 3 || !strings.Contains(lines[2], `"restarting":true`) {
						t.Fatalf("json output=%q", out.String())
					}
				} else {
					want := "Sign in at https://controller.example and enter this code: " + code + "\n" +
						"Compare the fingerprint before you confirm: " + testLoginFP + "\n" +
						"The code is valid until " + time.Unix(expires, 0).UTC().Format(time.RFC3339) + ".\n" +
						"Waiting for approval by an administrator.\n" +
						"New key accepted. The tunnel reconnects now.\n"
					if out.String() != want {
						t.Fatalf("stdout=%q want=%q", out.String(), want)
					}
				}
			})
		}
	}
}

func TestUpReauth_FirstCallBusyRetriesWithNewCode(t *testing.T) {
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
			p := payload.(*UpPayload)
			if !p.Reauth || !p.NewCode {
				t.Fatal("first-call busy retry dropped reauth or new_code")
			}
			return nil, &localclient.RemoteError{Code: "BUSY"}
		}),
	}
	if exit := r.Run(context.Background(), []string{"up", "--reauth"}); exit != 8 || calls < 2 {
		t.Fatalf("exit=%d calls=%d err=%q", exit, calls, errout.String())
	}
}

func TestUpReauth_PreauthKeyTextAndJSONAndWipe(t *testing.T) {
	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	wantKey := pak.WireValue()

	for _, asJSON := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "json"}[asJSON], func(t *testing.T) {
			var lastBuf []byte
			var out, errout bytes.Buffer
			r := Runner{
				Stdin:  strings.NewReader(wantKey + "\n"),
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(_ context.Context, _ string, method string, payload any) (json.RawMessage, error) {
					p := payload.(*UpPayload)
					if method != "up" || !p.Reauth || p.Login || p.NewCode || p.RotateKey || p.NetworkID != "" || p.ControllerURL != "" {
						t.Fatalf("bad preauth reauth payload: method=%q %+v", method, p)
					}
					if string(p.PreauthKey) != wantKey {
						t.Fatal("preauth key mismatch")
					}
					lastBuf = p.PreauthKey
					p.Wipe()
					return json.RawMessage(`{"state":"connecting","restarting":true}`), nil
				}),
			}
			args := []string{"up", "--reauth", "--preauth-key-stdin"}
			if asJSON {
				args = append(args, "--json")
			}
			if exit := r.Run(context.Background(), args); exit != 0 || errout.Len() != 0 {
				t.Fatalf("exit=%d stderr=%q", exit, errout.String())
			}
			if !bytes.Equal(lastBuf, make([]byte, len(lastBuf))) {
				t.Fatal("pre-auth key buffer not cleared")
			}
			if strings.Contains(out.String()+errout.String(), wantKey) {
				t.Fatal("pre-auth key appeared in output")
			}
			if asJSON {
				if !strings.Contains(out.String(), `"restarting":true`) || !strings.Contains(out.String(), `"state":"connecting"`) {
					t.Fatalf("json out=%q", out.String())
				}
			} else if out.String() != "New key accepted. The tunnel reconnects now.\n" {
				t.Fatalf("text out=%q", out.String())
			}
		})
	}
}

func TestUpRotateKey_TextJSONAndExitCodes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reply  string
		asJSON bool
		want   string
	}{
		{"connected-text", `{"state":"connected","nodeID":"22222222-2222-4222-8222-222222222222","networkID":"` + testLoginNet + `","addresses":["100.64.0.1/32"],"restarting":true}`, false, "New key accepted. The tunnel reconnects now.\n"},
		{"connected-json", `{"state":"connected","nodeID":"22222222-2222-4222-8222-222222222222","networkID":"` + testLoginNet + `","addresses":["100.64.0.1/32"],"restarting":true}`, true, `"restarting":true`},
		{"connecting-text", `{"state":"connecting","restarting":true}`, false, "New key accepted. The tunnel reconnects now.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errout bytes.Buffer
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(_ context.Context, _ string, method string, payload any) (json.RawMessage, error) {
					b, err := json.Marshal(payload)
					if err != nil {
						t.Fatal(err)
					}
					if method != "up" || string(b) != `{"rotate_key":true}` {
						t.Fatalf("method=%q wire=%s", method, b)
					}
					return json.RawMessage(tc.reply), nil
				}),
			}
			args := []string{"up", "--rotate-key"}
			if tc.asJSON {
				args = append(args, "--json")
			}
			if exit := r.Run(context.Background(), args); exit != 0 || errout.Len() != 0 {
				t.Fatalf("exit=%d stderr=%q", exit, errout.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("out=%q want substring=%q", out.String(), tc.want)
			}
		})
	}

	for _, tc := range []struct {
		code string
		want int
	}{
		{"UNIMPLEMENTED", 2},
		{"INVALID_ARGUMENT", 2},
		{"ENROLLMENT_FAILED", 5},
		{"BUSY", 8},
		{"NOT_CONNECTED", 4},
		{"TIMEOUT", 7},
	} {
		t.Run("err-"+tc.code, func(t *testing.T) {
			var out, errout bytes.Buffer
			start := time.Unix(1800000000, 0)
			now := start
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Now:    func() time.Time { return now },
				Wait:   func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
				Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return nil, &localclient.RemoteError{Code: tc.code}
				}),
			}
			defer func() {
				// Attempts at the controller are forgotten after 60 s (ADR-040).
				if waited := now.Sub(start); (tc.code == "BUSY") != (waited > time.Minute) {
					t.Errorf("waited %s", waited)
				}
				if tc.code == "ENROLLMENT_FAILED" && !strings.Contains(errout.String(), "--reauth") {
					t.Errorf("refusal does not name the next step: %q", errout.String())
				}
			}()
			if exit := r.Run(context.Background(), []string{"up", "--rotate-key"}); exit != tc.want || out.Len() != 0 {
				t.Fatalf("%s exit=%d want=%d out=%q err=%q", tc.code, exit, tc.want, out.String(), errout.String())
			}
		})
	}
}
