//go:build linux

package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/cli"
)

// AB-21/P1-12: exercise production framing, dispatch and rendering together;
// removing a field or adding an accidental field breaks the public JSON schema.
func TestAB21_CLIContractStableSocketOutput(t *testing.T) {
	if localControlUnprivileged(t) {
		return
	}
	runtime := &localControlRuntime{state: "connected", grant: true}
	socket, _ := localControlSocket(t, runtime)
	want := map[string]any{
		"state": "connected", "controllerConnected": true,
		"nodeID": "node-local", "networkID": "network-local",
		"addresses": []any{"100.64.0.1/32", "fd00::1/128"},
		"gateOpen":  true, "leaseExpires": float64(1796385600),
		"peers": []any{map[string]any{"nodeID": "peer", "addresses": []any{"100.64.0.2", "fd00::2"}, "lastHandshake": float64(0), "path": "relay"}},
	}
	first := localControlCLI(t, socket, 0, "status", "--json")
	second := localControlCLI(t, socket, 0, "--json", "status")
	var got map[string]any
	if json.Unmarshal([]byte(first), &got) != nil || !reflect.DeepEqual(got, want) || first != second {
		t.Fatal("status JSON schema or deterministic encoding changed")
	}
	text := localControlCLI(t, socket, 0, "status")
	for _, field := range []string{"State: connected", "Controller: connected", "Packet gate: open", "Peers (1 visible):", "last handshake: 0, path: relay"} {
		if !strings.Contains(text, field) {
			t.Fatal("text status omitted operational state")
		}
	}
	localControlCLI(t, socket, 0, "down", "--json")
	if text := localControlCLI(t, socket, 0, "down"); text != "Overlay is down (membership preserved)\n" {
		t.Fatal("idempotent down lost membership-preserved diagnostic")
	}
}

// AB-01/AB-21: daemon-originated usage and permission errors must survive the
// real local protocol without exposing dependency text, in either output mode.
func TestAB21_CLIContractSocketErrorCodes(t *testing.T) {
	if localControlUnprivileged(t) {
		return
	}
	for _, tc := range []struct {
		category string
		code     int
	}{{"INVALID_ARGUMENT", 2}, {"PERMISSION_DENIED", 3}, {"INTERNAL", 1}} {
		t.Run(tc.category, func(t *testing.T) {
			runtime := &localControlRuntime{state: "down", upErr: localControlFailure(tc.category)}
			socket, _ := localControlSocket(t, runtime)
			for _, mode := range [][]string{{"up"}, {"up", "--json"}} {
				localControlCLI(t, socket, tc.code, mode...)
			}
		})
	}
}

// AB-21/PG-33: absent explicit credential input, redirected stdin is never
// silently consumed as a prompt; the daemon's missing-key error is actionable.
func TestAB21_CLIContractNonTTYNoImplicitPrompt(t *testing.T) {
	if localControlUnprivileged(t) {
		return
	}
	runtime := &localControlRuntime{state: "down", upErr: localControlFailure("NOT_ENROLLED")}
	socket, _ := localControlSocket(t, runtime)
	input := strings.NewReader("SYNTHETIC_CREDENTIAL\n")
	var out, stderr bytes.Buffer
	r := cli.Runner{Stdin: input, Stdout: &out, Stderr: &stderr}
	if code := r.Run(context.Background(), []string{"up", "--socket", socket}); code != 5 {
		t.Fatalf("missing protected input exit=%d, want 5", code)
	}
	if input.Len() != len("SYNTHETIC_CREDENTIAL\n") || out.Len() != 0 || !strings.Contains(stderr.String(), "--preauth-key-file") || strings.Contains(stderr.String(), "SYNTHETIC_CREDENTIAL") {
		t.Fatal("implicit prompt consumed stdin or unsafe missing-key diagnostic")
	}
}
