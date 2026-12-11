package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/cli/localclient"
)

type r53AbandonPreparer struct {
	entered, release chan struct{}
	failure          bool
	prepared         bool
}

func (p *r53AbandonPreparer) AbandonPending(ctx context.Context) error {
	close(p.entered)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.release:
	}
	if p.failure {
		return errors.New("SYNTHETIC_SECRET_abandon_failure")
	}
	return nil
}

func (p *r53AbandonPreparer) PrepareUp(context.Context, string, string, []byte) error {
	p.prepared = true
	// ADR-143: stop before host installation; this is component evidence only.
	return errors.New("SYNTHETIC_SECRET_prepare_stop")
}

// ADR-117/143, AB-01/21: exercise runtime -> adapter -> strict dispatch -> CLI
// with a barrier, not timing guesses. Removing the distinct state, retaining
// Starting, or failing to clear abandonment after either outcome breaks this.
// This in-process transport does not establish a live binary/socket lab pass.
func TestAB01_AB21_AbandonStatusTransitionThroughCLI(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[failure], func(t *testing.T) {
			// P1-13/ADR-047: initial value for this test's bounded stage deadline.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p := &r53AbandonPreparer{entered: make(chan struct{}), release: make(chan struct{}), failure: failure}
			m, err := agentruntime.NewManaged(ctx, &agentruntime.Runtime{}, p)
			if err != nil {
				t.Fatal(err)
			}
			views, err := adapters.NewViews(ctx)
			if err != nil {
				t.Fatal(err)
			}
			a, err := adapters.New(adapters.Config{Runtime: m, Installed: views})
			if err != nil {
				t.Fatal(err)
			}
			h, err := lifecycle.New(lifecycle.Dependencies{Runtime: m, Status: a})
			if err != nil {
				t.Fatal(err)
			}
			caller := cliCaller(func(ctx context.Context, _ string, method string, payload any) (json.RawMessage, error) {
				var raw json.RawMessage
				if payload != nil {
					var err error
					raw, err = json.Marshal(payload)
					if err != nil {
						return nil, err
					}
				}
				defer clear(raw)
				wire, err := json.Marshal(localapi.Request{Version: 1, Method: method, Payload: raw})
				if err != nil {
					return nil, err
				}
				defer clear(wire)
				req, err := localapi.DecodeRequest(wire)
				if err != nil {
					return nil, err
				}
				resp, err := h.Handle(ctx, req)
				if err != nil {
					return nil, err
				}
				if !resp.OK {
					return nil, &localclient.RemoteError{Code: resp.Error.Code}
				}
				return resp.Payload, nil
			})
			var upOut, upErr bytes.Buffer
			up := cli.Runner{Caller: caller, Stdin: strings.NewReader("zhpa_" + strings.Repeat("A", 43) + "\n"), Stdout: &upOut, Stderr: &upErr}
			done := make(chan int, 1)
			go func() { done <- up.Run(ctx, []string{"up", "--abandon-pending", "--preauth-key-stdin", "--json"}) }()
			var once sync.Once
			release := func() { once.Do(func() { close(p.release) }) }
			joined := false
			defer func() {
				release()
				cancel()
				if !joined {
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Error("CLI worker did not join")
					}
				}
			}()
			select {
			case <-p.entered:
			case <-ctx.Done():
				t.Fatal("abandonment did not start")
			}
			if st := m.Snapshot(); st.Starting || st.Running || st.Stopping {
				t.Error("abandonment advertised as a connection attempt")
			}
			checkStatus := func(want string) {
				t.Helper()
				var out, diagnostic bytes.Buffer
				r := cli.Runner{Caller: caller, Stdout: &out, Stderr: &diagnostic}
				if r.Run(ctx, []string{"status", "--json"}) != 0 {
					t.Fatal("status CLI failed")
				}
				var status map[string]any
				if json.Unmarshal(out.Bytes(), &status) != nil || status["state"] != want || status["gateOpen"] != false || status["controllerConnected"] != false {
					t.Errorf("status did not report the expected closed state: %s", want)
				}
				if status["abandoning"] == true && want != "abandoning" {
					t.Error("abandoning field remained set")
				}
			}
			checkStatus("abandoning")
			release()
			select {
			case code := <-done:
				joined = true
				if code == 0 {
					t.Error("fixture's refused enrollment reported success")
				}
			case <-ctx.Done():
				t.Fatal("CLI worker timed out")
			}
			checkStatus("down")
			if p.prepared == failure {
				t.Error("abandonment failure did not stop preparation, or success skipped it")
			}
			if strings.Contains(upOut.String()+upErr.String(), "SYNTHETIC_SECRET") || strings.Contains(upOut.String()+upErr.String(), "zhpa_") {
				t.Error("failure exposed credential material")
			}
		})
	}
}
