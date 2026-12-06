package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/cli"
)

func TestAB21_CLI_ControllerFlagRejectsBeforeCredentialRead(t *testing.T) {
	for _, raw := range []string{
		"https://SYNTHETIC_SECRET_user:SYNTHETIC_SECRET_password@host.invalid",
		"https://host.invalid/private", "https://host.invalid?", "https://host.invalid#",
		"", "http://host.invalid", "https://[fe80::1%25eth0]", strings.Repeat("x", 2049),
	} {
		for _, machine := range []bool{false, true} {
			var out, errout bytes.Buffer
			input := strings.NewReader("zhpa_" + strings.Repeat("A", 43) + "\n")
			before := input.Len()
			r := cli.Runner{Stdin: input, Stdout: &out, Stderr: &errout, Caller: cliCaller(func(context.Context, string, string, any) (json.RawMessage, error) {
				t.Fatal("invalid controller reached daemon")
				return nil, nil
			})}
			args := []string{"up", "--controller=" + raw, "--preauth-key-stdin"}
			if machine {
				args = append(args, "--json")
			}
			if code := r.Run(context.Background(), args); code != 2 || out.Len() != 0 || errout.String() != "zedhub up: invalid command flag or argument\n" || input.Len() != before {
				t.Fatal("controller rejection leaked input, read credentials, or used wrong exit code")
			}
		}
	}
}

func TestAB21_CLI_ControllerFlagNormalizedInWirePayload(t *testing.T) {
	for _, raw := range []string{"Controller.Example:8443", "https://controller.example:8443/"} {
		calls := 0
		r := cli.Runner{Caller: cliCaller(func(_ context.Context, _, method string, payload any) (json.RawMessage, error) {
			calls++
			wire, err := json.Marshal(payload)
			if err != nil || method != "up" || string(wire) != `{"controller_url":"https://controller.example:8443"}` {
				t.Fatal("normalized controller did not reach existing wire field")
			}
			return json.RawMessage(`{"state":"connected"}`), nil
		})}
		if r.Run(context.Background(), []string{"up", "--controller", raw}) != 0 || calls != 1 {
			t.Fatal("valid controller rejected")
		}
	}
}
