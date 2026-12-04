package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/cli/localclient"
)

func TestAB04_CLINetworkBinding(t *testing.T) {
	for _, args := range [][]string{
		{"up", "--network", "11111111-2222-4333-8444-555555555555"},
		{"--network=11111111-2222-4333-8444-555555555555", "up", "--controller=https://example.invalid"},
	} {
		var calls int
		r := Runner{Caller: callFunc(func(ctx context.Context, _, method string, p any) (json.RawMessage, error) {
			calls++
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]string
			if json.Unmarshal(b, &wire) != nil || method != "up" || wire["network"] != "11111111-2222-4333-8444-555555555555" {
				t.Fatal("network did not reach local request")
			}
			d, ok := ctx.Deadline()
			if !ok || time.Until(d) < 55*time.Second || time.Until(d) > 60*time.Second {
				t.Fatal("up did not receive ADR-110 deadline")
			}
			return json.RawMessage(`{"state":"connected"}`), nil
		})}
		if r.Run(context.Background(), args) != 0 || calls != 1 {
			t.Fatal("valid network rejected")
		}
	}
}

func TestAB21_CLIInvalidNetworkNeverCallsDaemon(t *testing.T) {
	for _, args := range [][]string{
		{"up", "--network="}, {"up", "--network"},
		{"up", "--network=SYNTHETIC_SECRET_network"},
		{"up", "--network=ABCDEFAB-2222-4333-8444-555555555555"},
		{"up", "--network=11111111_2222-4333-8444-555555555555"},
		{"status", "--network=11111111-2222-4333-8444-555555555555"},
	} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			t.Fatal("invalid network reached daemon")
			return nil, nil
		})}
		if r.Run(context.Background(), args) != 2 || out.Len() != 0 || strings.Contains(errout.String(), "SYNTHETIC_SECRET") {
			t.Fatal("invalid network not safely rejected")
		}
	}
}

func TestAB21_CLINotConnectedOutput(t *testing.T) {
	for _, args := range [][]string{{"up"}, {"up", "--json"}} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return nil, &localclient.RemoteError{Code: "NOT_CONNECTED"}
		})}
		if r.Run(context.Background(), args) == 0 || out.Len() != 0 || !strings.Contains(errout.String(), "keeps trying") {
			t.Fatal("not-connected response did not explain continued connection attempts")
		}
	}
}
