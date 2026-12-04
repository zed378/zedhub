package cli

import (
	"encoding/json"
	"fmt"
	"net/netip"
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
		if unicode.IsControl(r) {
			return '\ufffd'
		}
		return r
	}, s)
}

// These independent client types use only fields named in P1-11/P1-12 (U96).
// Full status/ping response field optionality needs coordinator confirmation (P1-12).
type summary struct {
	State     string   `json:"state"`
	NodeID    string   `json:"node_id,omitempty"`
	NetworkID string   `json:"network_id,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Message   string   `json:"message,omitempty"`
}
type probe struct {
	Seq       uint32 `json:"seq"`
	PeerIP    string `json:"peer_ip"`
	RTTNS     int64  `json:"rtt_ns"`
	Transport string `json:"transport"`
	Status    string `json:"status"`
}
type pingResult struct {
	Transmitted uint32  `json:"transmitted"`
	Received    uint32  `json:"received"`
	Probes      []probe `json:"probes"`
}

func (r Runner) render(c command, b json.RawMessage) int {
	if c.method == "ping" {
		var p pingResult
		if localclient.Decode(b, &p) != nil || p.Transmitted < 1 || int64(p.Transmitted) > int64(c.count) || p.Received > p.Transmitted || len(p.Probes) > c.count {
			return r.failure(c.method, 1, "invalid daemon ping response")
		}
		var text strings.Builder
		seen := make(map[uint32]bool)
		var matched uint32
		for _, v := range p.Probes {
			if _, err := netip.ParseAddr(v.PeerIP); err != nil {
				return r.failure(c.method, 1, "invalid daemon ping address")
			}
			if seen[v.Seq] {
				return r.failure(c.method, 1, "duplicate daemon ping sequence")
			}
			seen[v.Seq] = true
			if v.Status == "ok" {
				matched++
			}
			if v.Seq < 1 || v.Seq > p.Transmitted || v.RTTNS < 0 || v.Transport != "direct" || (v.Status != "ok" && v.Status != "timeout" && v.Status != "error") {
				return r.failure(c.method, 1, "invalid daemon ping response")
			}
			fmt.Fprintf(&text, "  seq=%d from %s: time=%.2fms (%s, direct WireGuard)\n", v.Seq, v.PeerIP, float64(v.RTTNS)/1e6, v.Status)
		}
		if matched != p.Received || (len(p.Probes) > 0 && len(p.Probes) != int(p.Transmitted)) {
			return r.failure(c.method, 1, "inconsistent daemon ping summary")
		}
		fmt.Fprintf(&text, "%d probes transmitted, %d replies matched, %.0f%% loss\n", p.Transmitted, p.Received, 100*float64(p.Transmitted-p.Received)/float64(p.Transmitted))
		code := 0
		if p.Received == 0 {
			code = 6
		}
		if c.json {
			return r.jsonOutput(p, code)
		}
		if r.output(diag.Redact(text.String())) != 0 {
			return 1
		}
		return code
	}
	var s summary
	if localclient.Decode(b, &s) != nil || s.State == "" {
		return r.failure(c.method, 1, "invalid daemon response; complete status schema requires P1-11 contract confirmation")
	}
	code := 0
	switch s.State {
	case "disabled", "expired", "removed":
		code = 5
	case "down", "connecting", "connected", "offline-lease", "gate-closed":
	default:
		return r.failure(c.method, 1, "unknown daemon participation state")
	}
	if c.method == "down" && s.State != "down" {
		return r.failure(c.method, 1, "daemon did not confirm overlay down")
	}
	if c.method == "up" && code == 0 && s.State != "connected" && s.State != "offline-lease" {
		return r.failure(c.method, 1, "daemon did not confirm overlay activation")
	}
	s.NodeID = safeText(s.NodeID)
	s.NetworkID = safeText(s.NetworkID)
	s.Message = safeText(s.Message)
	for i := range s.Addresses {
		s.Addresses[i] = safeText(s.Addresses[i])
	}
	if c.json {
		return r.jsonOutput(s, code)
	}
	if c.method == "down" {
		if s.State != "down" {
			return r.failure(c.method, 1, "invalid daemon down response")
		}
		return r.output("Overlay is down (membership preserved)\n")
	}
	var text strings.Builder
	if c.method == "up" && code == 0 {
		text.WriteString("Overlay is up\n")
	}
	fmt.Fprintf(&text, "State: %s\nNode ID: %s\nNetwork ID: %s\nAddresses: %s\n", s.State, s.NodeID, s.NetworkID, strings.Join(s.Addresses, ", "))
	if r.output(diag.Redact(text.String())) != 0 {
		return 1
	}
	return code
}

func (r Runner) jsonOutput(value any, code int) int {
	b, err := json.Marshal(value)
	if err != nil {
		return r.failure("command", 1, "cannot encode command result")
	}
	// Redact before JSON encoding again to preserve valid JSON if text contains quotes (AB-21).
	var v any
	if json.Unmarshal(b, &v) != nil {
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
