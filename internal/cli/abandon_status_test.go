package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// ADR-143: status must distinguish abandonment from a connection attempt.
func TestStatusRendersAbandoning(t *testing.T) {
	for _, args := range [][]string{{"status"}, {"status", "--json"}} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"abandoning","abandoning":true,"controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`), nil
		})}
		if code := r.Run(context.Background(), args); code != 0 || !strings.Contains(out.String(), "abandoning") || errout.Len() != 0 {
			t.Fatalf("abandoning status refused: exit=%d", code)
		}
		if len(args) > 1 && !strings.Contains(out.String(), `"abandoning":true`) {
			t.Fatal("JSON status lost abandonment flag")
		}
	}
}
