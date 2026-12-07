package adapters_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/adapters"
)

// AB-21: raw handshake failures and invalid selectors never reach local output.
func TestAB21_StatusAndSelectorDiscardRawInput(t *testing.T) {
	const canary = "synthetic-u325-token-route.invalid"
	a, _, _, _, h := fixture(t)
	h.err = errors.New("private_key=" + canary + "\ncookie=" + canary)
	status, err := a.Status(t.Context())
	if !errors.Is(err, adapters.ErrUnavailable) {
		t.Fatal("handshake failure lost its safe diagnostic category")
	}
	encoded, encodeErr := json.Marshal(status)
	if encodeErr != nil || strings.Contains(string(encoded), canary) || strings.Contains(err.Error(), canary) {
		t.Fatal("handshake diagnostic exposed synthetic canary")
	}
	h.err = nil
	status, err = a.Status(t.Context())
	if err != nil || !status.GateOpen || len(status.Peers) != 1 {
		t.Fatal("healthy installed status unavailable")
	}
	encoded, encodeErr = json.Marshal(status)
	if encodeErr != nil || strings.Contains(string(encoded), canary) {
		t.Fatal("healthy diagnostic exposed synthetic canary")
	}
	peer, found, err := a.ResolvePeer(t.Context(), canary)
	encoded, encodeErr = json.Marshal(peer)
	if err != nil || found || encodeErr != nil || strings.Contains(string(encoded), canary) {
		t.Fatal("invalid selector escaped into local output")
	}
}
