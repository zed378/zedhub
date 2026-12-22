package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/diag"
)

var preauthText = regexp.MustCompile(`zhpa_[A-Za-z0-9_-]{43}`)

func safeText(s string) string {
	s = preauthText.ReplaceAllString(diag.Redact(s), diag.Redacted)
	return strings.Map(func(r rune) rune {
		// AB-21: replace Unicode format characters (category Cf, e.g. bidi overrides)
		// alongside controls so daemon text cannot reorder terminal diagnostics.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '\ufffd'
		}
		return r
	}, s)
}

type operationResult struct {
	State     string   `json:"state"`
	NodeID    string   `json:"nodeID,omitempty"`
	NetworkID string   `json:"networkID,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	// Lifecycle replies may carry the complete ADR-099 status projection.
	ControllerConnected *bool        `json:"controllerConnected,omitempty"`
	GateOpen            *bool        `json:"gateOpen,omitempty"`
	LeaseExpires        *int64       `json:"leaseExpires,omitempty"`
	Peers               []peerResult `json:"peers,omitempty"`
}

type operationWire struct {
	State               string      `json:"state"`
	NodeID              string      `json:"nodeID,omitempty"`
	NetworkID           string      `json:"networkID,omitempty"`
	Addresses           []*string   `json:"addresses,omitempty"`
	ControllerConnected *bool       `json:"controllerConnected,omitempty"`
	GateOpen            *bool       `json:"gateOpen,omitempty"`
	LeaseExpires        *int64      `json:"leaseExpires,omitempty"`
	Peers               []*peerWire `json:"peers,omitempty"`
}

type peerResult struct {
	NodeID        string   `json:"nodeID"`
	Addresses     []string `json:"addresses"`
	LastHandshake int64    `json:"lastHandshake"`
}

type peerWire struct {
	NodeID        string    `json:"nodeID"`
	Addresses     []*string `json:"addresses"`
	LastHandshake int64     `json:"lastHandshake"`
}

type statusResult struct {
	State               string       `json:"state"`
	Abandoning          bool         `json:"abandoning,omitempty"`
	ControllerConnected bool         `json:"controllerConnected"`
	NodeID              string       `json:"nodeID"`
	NetworkID           string       `json:"networkID"`
	Addresses           []string     `json:"addresses"`
	GateOpen            bool         `json:"gateOpen"`
	LeaseExpires        int64        `json:"leaseExpires"`
	Peers               []peerResult `json:"peers"`
}

type statusWire struct {
	State               *string      `json:"state"`
	Abandoning          *bool        `json:"abandoning,omitempty"`
	ControllerConnected *bool        `json:"controllerConnected"`
	NodeID              *string      `json:"nodeID"`
	NetworkID           *string      `json:"networkID"`
	Addresses           *[]*string   `json:"addresses"`
	GateOpen            *bool        `json:"gateOpen"`
	LeaseExpires        *int64       `json:"leaseExpires"`
	Peers               *[]*peerWire `json:"peers"`
}

type pingResult struct {
	Transmitted uint32  `json:"transmitted"`
	Received    uint32  `json:"received"`
	RTTMinMs    float64 `json:"rttMinMs"`
	RTTAvgMs    float64 `json:"rttAvgMs"`
	RTTMaxMs    float64 `json:"rttMaxMs"`
}

type pingWire struct {
	Transmitted *uint32  `json:"transmitted"`
	Received    *uint32  `json:"received"`
	RTTMinMs    *float64 `json:"rttMinMs"`
	RTTAvgMs    *float64 `json:"rttAvgMs"`
	RTTMaxMs    *float64 `json:"rttMaxMs"`
}

func (r Runner) render(c command, b json.RawMessage) int {
	if c.method == "ping" {
		var wire pingWire
		if localclient.Decode(b, &wire) != nil || wire.Transmitted == nil || wire.Received == nil || wire.RTTMinMs == nil || wire.RTTAvgMs == nil || wire.RTTMaxMs == nil {
			return r.failure(c.method, 1, "invalid daemon ping response")
		}
		p := pingResult{Transmitted: *wire.Transmitted, Received: *wire.Received, RTTMinMs: *wire.RTTMinMs, RTTAvgMs: *wire.RTTAvgMs, RTTMaxMs: *wire.RTTMaxMs}
		if p.Transmitted < 1 || int64(p.Transmitted) > int64(c.count) || p.Received > p.Transmitted || p.RTTMinMs < 0 || p.RTTAvgMs < p.RTTMinMs || p.RTTMaxMs < p.RTTAvgMs || (p.Received == 0 && (p.RTTMinMs != 0 || p.RTTAvgMs != 0 || p.RTTMaxMs != 0)) {
			return r.failure(c.method, 1, "invalid daemon ping response")
		}
		code := 0
		if p.Received == 0 {
			code = 6
		}
		if c.json {
			return r.jsonOutput(p, code)
		}
		var text strings.Builder
		fmt.Fprintf(&text, "PING %s via direct WireGuard:\n%d probes transmitted, %d replies matched\nRTT min/avg/max = %.3f/%.3f/%.3f ms\n", safeText(c.target), p.Transmitted, p.Received, p.RTTMinMs, p.RTTAvgMs, p.RTTMaxMs)
		if r.output(diag.Redact(text.String())) != 0 {
			return 1
		}
		return code
	}

	if c.method == "status" {
		s, ok := decodeStatus(b)
		if !ok || !validState(s.State) {
			return r.failure(c.method, 1, "invalid daemon status response")
		}
		s = redactStatus(s)
		code := 0
		if s.State == "disabled" || s.State == "expired" || s.State == "removed" {
			code = 5
		}
		if c.json {
			return r.jsonOutput(s, code)
		}
		if r.output(statusText(s)) != 0 {
			return 1
		}
		return code
	}

	s, ok := decodeOperation(b)
	if !ok || !validState(s.State) {
		return r.failure(c.method, 1, "invalid daemon response")
	}
	code := 0
	if s.State == "disabled" || s.State == "expired" || s.State == "removed" {
		code = 5
	}
	if c.method == "down" && s.State != "down" {
		return r.failure(c.method, 1, "daemon did not confirm overlay down")
	}
	if c.method == "up" && code == 0 && s.State != "connected" && s.State != "offline-lease" {
		return r.failure(c.method, 1, "daemon did not confirm overlay activation")
	}
	s.NodeID = safeText(s.NodeID)
	s.NetworkID = safeText(s.NetworkID)
	for i := range s.Addresses {
		s.Addresses[i] = safeText(s.Addresses[i])
	}
	if c.json {
		return r.jsonOutput(s, code)
	}
	if c.method == "down" {
		return r.output("Overlay is down (membership preserved)\n")
	}
	var text strings.Builder
	if code == 0 {
		text.WriteString("Overlay is up\n")
	}
	fmt.Fprintf(&text, "State: %s\nNode ID: %s\nNetwork ID: %s\nAddresses: %s\n", safeText(s.State), s.NodeID, s.NetworkID, strings.Join(s.Addresses, ", "))
	if r.output(diag.Redact(text.String())) != 0 {
		return 1
	}
	return code
}

func decodeStrings(in []*string) ([]string, bool) {
	if in == nil {
		return nil, true
	}
	out := make([]string, len(in))
	for i, s := range in {
		if s == nil {
			return nil, false
		}
		out[i] = *s
	}
	return out, true
}

func decodePeers(in []*peerWire) ([]peerResult, bool) {
	if in == nil {
		return nil, true
	}
	out := make([]peerResult, len(in))
	for i, p := range in {
		if p == nil {
			return nil, false
		}
		addresses, ok := decodeStrings(p.Addresses)
		if !ok {
			return nil, false
		}
		out[i] = peerResult{NodeID: p.NodeID, Addresses: addresses, LastHandshake: p.LastHandshake}
	}
	return out, true
}

func decodeOperation(b json.RawMessage) (operationResult, bool) {
	var wire operationWire
	if localclient.Decode(b, &wire) != nil {
		return operationResult{}, false
	}
	addresses, ok := decodeStrings(wire.Addresses)
	if !ok {
		return operationResult{}, false
	}
	peers, ok := decodePeers(wire.Peers)
	if !ok {
		return operationResult{}, false
	}
	return operationResult{
		State:               wire.State,
		NodeID:              wire.NodeID,
		NetworkID:           wire.NetworkID,
		Addresses:           addresses,
		ControllerConnected: wire.ControllerConnected,
		GateOpen:            wire.GateOpen,
		LeaseExpires:        wire.LeaseExpires,
		Peers:               peers,
	}, true
}

func decodeStatus(b json.RawMessage) (statusResult, bool) {
	var wire statusWire
	if localclient.Decode(b, &wire) != nil || wire.State == nil || wire.ControllerConnected == nil || wire.NodeID == nil || wire.NetworkID == nil || wire.Addresses == nil || wire.GateOpen == nil || wire.LeaseExpires == nil || wire.Peers == nil || *wire.State == "" {
		return statusResult{}, false
	}
	addresses, ok := decodeStrings(*wire.Addresses)
	if !ok {
		return statusResult{}, false
	}
	peers, ok := decodePeers(*wire.Peers)
	if !ok {
		return statusResult{}, false
	}
	for i := range peers {
		if peers[i].Addresses == nil {
			peers[i].Addresses = []string{}
		}
	}
	s := statusResult{State: *wire.State, ControllerConnected: *wire.ControllerConnected, NodeID: *wire.NodeID, NetworkID: *wire.NetworkID, Addresses: addresses, GateOpen: *wire.GateOpen, LeaseExpires: *wire.LeaseExpires, Peers: peers}
	if wire.Abandoning != nil {
		s.Abandoning = *wire.Abandoning
	}
	return s, true
}

func validState(state string) bool {
	switch state {
	case "disabled", "expired", "removed", "down", "connecting", "connected", "offline-lease", "gate-closed", "abandoning":
		return true
	default:
		return false
	}
}

func redactStatus(s statusResult) statusResult {
	s.State = safeText(s.State)
	s.NodeID = safeText(s.NodeID)
	s.NetworkID = safeText(s.NetworkID)
	for i := range s.Addresses {
		s.Addresses[i] = safeText(s.Addresses[i])
	}
	for i := range s.Peers {
		s.Peers[i].NodeID = safeText(s.Peers[i].NodeID)
		for j := range s.Peers[i].Addresses {
			s.Peers[i].Addresses[j] = safeText(s.Peers[i].Addresses[j])
		}
	}
	return s
}

func statusText(s statusResult) string {
	controller, gate := "disconnected", "closed"
	if s.ControllerConnected {
		controller = "connected"
	}
	if s.GateOpen {
		gate = "open"
	}
	var text strings.Builder
	fmt.Fprintf(&text, "State: %s\nController: %s\nNode ID: %s\nNetwork ID: %s\nAddresses: %s\nPacket gate: %s\nLease expires (Unix seconds): %d\nPeers (%d visible):\n", s.State, controller, s.NodeID, s.NetworkID, strings.Join(s.Addresses, ", "), gate, s.LeaseExpires, len(s.Peers))
	for _, peer := range s.Peers {
		fmt.Fprintf(&text, "  %s: %s (last handshake: %d)\n", peer.NodeID, strings.Join(peer.Addresses, ", "), peer.LastHandshake)
	}
	return diag.Redact(text.String())
}

func (r Runner) jsonOutput(value any, code int) int {
	b, err := json.Marshal(value)
	if err != nil {
		return r.failure("command", 1, "cannot encode command result")
	}
	// Redact before JSON encoding again to preserve valid JSON if text contains quotes (AB-21).
	// UseNumber keeps 64-bit timestamps exact instead of rounding through float64.
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return 1
	}
	var scrub func(any) any
	scrub = func(x any) any {
		switch t := x.(type) {
		case string:
			return safeText(t)
		case []any:
			for i := range t {
				t[i] = scrub(t[i])
			}
			return t
		case map[string]any:
			for k, v := range t {
				t[k] = scrub(v)
			}
			return t
		default:
			return x
		}
	}
	b, err = json.Marshal(scrub(v))
	if err != nil {
		return 1
	}
	if r.output(string(b)+"\n") != 0 {
		return 1
	}
	return code
}
