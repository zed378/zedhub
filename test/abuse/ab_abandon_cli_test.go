package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/cli/localclient"
)

// ADR-117/AB-21: exercise CLI serialization and real strict dispatch together;
// this in-process transport does not establish filesystem socket authorization.
func TestAB21_AbandonCLI_StrictDispatchAndSecretErasure(t *testing.T) {
	for _, code := range []string{"", "INVALID_ARGUMENT", "BUSY", "INTERNAL"} {
		t.Run("runtime_"+code, func(t *testing.T) {
			runtime := &u185Runtime{code: code}
			h, err := lifecycle.New(lifecycle.Dependencies{Runtime: runtime, Status: runtime})
			if err != nil {
				t.Fatal(err)
			}
			bridge := &u185Caller{handler: h}
			var out, errout bytes.Buffer
			key := "zhpa_" + strings.Repeat("A", 43)
			runner := cli.Runner{Stdin: strings.NewReader(key + "\n"), Stdout: &out, Stderr: &errout, Caller: bridge}
			exit := runner.Run(context.Background(), []string{"up", "--abandon-pending", "--preauth-key-stdin"})
			if runtime.abandoned != 1 || runtime.up != (code == "") {
				t.Fatal("abandonment failure did not stop enrollment, or abandonment was skipped")
			}
			want := 1
			switch code {
			case "":
				want = 0
			case "INVALID_ARGUMENT":
				want = 2
			case "BUSY":
				want = 8 // ADR-152
			}
			if exit != want {
				t.Fatalf("exit=%d want=%d", exit, want)
			}
			if strings.Contains(out.String()+errout.String(), key) || strings.Contains(out.String()+errout.String(), "SYNTHETIC_SECRET") {
				t.Fatal("secret disclosed in CLI output")
			}
			for _, b := range bridge.borrowed.PreauthKey {
				if b != 0 {
					t.Fatal("transient credential was retained")
				}
			}
		})
	}
}

type u185Runtime struct {
	code      string
	abandoned int
	up        bool
}

func (r *u185Runtime) AbandonPending(context.Context) error {
	r.abandoned++
	if r.code != "" {
		return u185Error(r.code)
	}
	return nil
}
func (r *u185Runtime) Up(context.Context, string, string, string) error { r.up = true; return nil }
func (*u185Runtime) Down(context.Context) error                         { return nil }

func (r *u185Runtime) Status(context.Context) (lifecycle.Status, error) {
	state := "down"
	if r.up {
		state = "connected"
	}
	return lifecycle.Status{State: state, GateOpen: r.up, ControllerConnected: r.up}, nil
}

type u185Error string

func (u185Error) Error() string            { return "SYNTHETIC_SECRET_dependency" }
func (e u185Error) LocalErrorCode() string { return string(e) }

type u185Caller struct {
	handler  *lifecycle.Handler
	borrowed *cli.UpPayload
}

func (c *u185Caller) Call(ctx context.Context, _ string, method string, payload any) (json.RawMessage, error) {
	c.borrowed = payload.(*cli.UpPayload)
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	wire, err := json.Marshal(localapi.Request{Version: 1, Method: method, Payload: b})
	if err != nil {
		return nil, err
	}
	defer clear(wire)
	req, err := localapi.DecodeRequest(wire)
	if err != nil {
		return nil, err
	}
	resp, err := c.handler.Handle(ctx, req)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, &localclient.RemoteError{Code: resp.Error.Code}
	}
	return resp.Payload, nil
}
