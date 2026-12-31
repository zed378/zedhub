package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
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

type pendingResult struct {
	Reason             string `json:"reason"`
	UserCode           string `json:"user_code,omitempty"`
	LoginOrigin        string `json:"login_origin,omitempty"`
	MachineFingerprint string `json:"machine_fingerprint"`
	ExpiresAtUnix      int64  `json:"expires_at_unix,omitempty"`
}

func (pendingResult) String() string             { return diag.Redacted }
func (pendingResult) GoString() string           { return diag.Redacted }
func (pendingResult) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (pendingResult) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type pendingWire struct {
	Reason             *string `json:"reason"`
	UserCode           *string `json:"user_code,omitempty"`
	LoginOrigin        *string `json:"login_origin,omitempty"`
	MachineFingerprint *string `json:"machine_fingerprint"`
	ExpiresAtUnix      *int64  `json:"expires_at_unix,omitempty"`
}

type operationResult struct {
	State      string         `json:"state"`
	NodeID     string         `json:"nodeID,omitempty"`
	NetworkID  string         `json:"networkID,omitempty"`
	Addresses  []string       `json:"addresses,omitempty"`
	Pending    *pendingResult `json:"pending,omitempty"`
	Restarting bool           `json:"restarting,omitempty"`
	// ExitSelected says after "down" that internet traffic stays blocked.
	ExitSelected bool `json:"exitSelected,omitempty"`
	// Lifecycle replies may carry the complete ADR-099 status projection.
	ControllerConnected *bool        `json:"controllerConnected,omitempty"`
	GateOpen            *bool        `json:"gateOpen,omitempty"`
	LeaseExpires        *int64       `json:"leaseExpires,omitempty"`
	Peers               []peerResult `json:"peers,omitempty"`
}

type operationWire struct {
	State               string          `json:"state"`
	NodeID              string          `json:"nodeID,omitempty"`
	NetworkID           string          `json:"networkID,omitempty"`
	Addresses           []*string       `json:"addresses,omitempty"`
	Pending             json.RawMessage `json:"pending,omitempty"`
	Restarting          *bool           `json:"restarting,omitempty"`
	ExitSelected        bool            `json:"exitSelected,omitempty"`
	ControllerConnected *bool           `json:"controllerConnected,omitempty"`
	GateOpen            *bool           `json:"gateOpen,omitempty"`
	LeaseExpires        *int64          `json:"leaseExpires,omitempty"`
	Peers               []*peerWire     `json:"peers,omitempty"`
}

const (
	maxNetcheckRelays    = 16
	maxNetcheckLatencyMS = 60000
)

type peerResult struct {
	NodeID        string   `json:"nodeID"`
	Addresses     []string `json:"addresses"`
	LastHandshake int64    `json:"lastHandshake"`
	Path          string   `json:"path,omitempty"`
}

type peerWire struct {
	NodeID        string          `json:"nodeID"`
	Addresses     []*string       `json:"addresses"`
	LastHandshake int64           `json:"lastHandshake"`
	Path          json.RawMessage `json:"path,omitempty"`
}

type statusResult struct {
	State               string       `json:"state"`
	Version             string       `json:"version,omitempty"`
	Abandoning          bool         `json:"abandoning,omitempty"`
	ControllerConnected bool         `json:"controllerConnected"`
	NodeID              string       `json:"nodeID"`
	NetworkID           string       `json:"networkID"`
	Addresses           []string     `json:"addresses"`
	GateOpen            bool         `json:"gateOpen"`
	LeaseExpires        int64        `json:"leaseExpires"`
	KeyExpires          int64        `json:"keyExpires,omitempty"`
	KeyExpiringSoon     bool         `json:"keyExpiringSoon,omitempty"`
	KeyChangePending    bool         `json:"keyChangePending,omitempty"`
	InterfaceName       string       `json:"interfaceName,omitempty"`
	DNSState            string       `json:"dnsState,omitempty"`
	DNSBaseDomain       string       `json:"dnsBaseDomain,omitempty"`
	AdvertisedRoutes    []string     `json:"advertisedRoutes,omitempty"`
	AdvertisedState     string       `json:"advertisedState,omitempty"`
	ForwardingOff       []string     `json:"forwardingOff,omitempty"`
	RouteConflicts      []string     `json:"routeConflicts,omitempty"`
	ExitOffered         []string     `json:"exitOffered,omitempty"`
	ExitOfferedState    string       `json:"exitOfferedState,omitempty"`
	ExitForwardingOff   []string     `json:"exitForwardingOff,omitempty"`
	ExitSelected        string       `json:"exitSelected,omitempty"`
	ExitState           string       `json:"exitState,omitempty"`
	ExitAllowLAN        bool         `json:"exitAllowLAN,omitempty"`
	ExitBlockedFamilies []string     `json:"exitBlockedFamilies,omitempty"`
	ExitDNS             []string     `json:"exitDNS,omitempty"`
	Peers               []peerResult `json:"peers"`
}

type statusWire struct {
	State               *string      `json:"state"`
	Version             string       `json:"version,omitempty"`
	Abandoning          *bool        `json:"abandoning,omitempty"`
	ControllerConnected *bool        `json:"controllerConnected"`
	NodeID              *string      `json:"nodeID"`
	NetworkID           *string      `json:"networkID"`
	Addresses           *[]*string   `json:"addresses"`
	GateOpen            *bool        `json:"gateOpen"`
	LeaseExpires        *int64       `json:"leaseExpires"`
	KeyExpires          int64        `json:"keyExpires,omitempty"`
	KeyExpiringSoon     bool         `json:"keyExpiringSoon,omitempty"`
	KeyChangePending    bool         `json:"keyChangePending,omitempty"`
	InterfaceName       string       `json:"interfaceName,omitempty"`
	DNSState            string       `json:"dnsState,omitempty"`
	DNSBaseDomain       string       `json:"dnsBaseDomain,omitempty"`
	AdvertisedRoutes    []string     `json:"advertisedRoutes,omitempty"`
	AdvertisedState     string       `json:"advertisedState,omitempty"`
	ForwardingOff       []string     `json:"forwardingOff,omitempty"`
	RouteConflicts      []string     `json:"routeConflicts,omitempty"`
	ExitOffered         []string     `json:"exitOffered,omitempty"`
	ExitOfferedState    string       `json:"exitOfferedState,omitempty"`
	ExitForwardingOff   []string     `json:"exitForwardingOff,omitempty"`
	ExitSelected        string       `json:"exitSelected,omitempty"`
	ExitState           string       `json:"exitState,omitempty"`
	ExitAllowLAN        bool         `json:"exitAllowLAN,omitempty"`
	ExitBlockedFamilies []string     `json:"exitBlockedFamilies,omitempty"`
	ExitDNS             []string     `json:"exitDNS,omitempty"`
	Peers               *[]*peerWire `json:"peers"`
}

type pingResult struct {
	Transmitted uint32  `json:"transmitted"`
	Received    uint32  `json:"received"`
	RTTMinMs    float64 `json:"rttMinMs"`
	RTTAvgMs    float64 `json:"rttAvgMs"`
	RTTMaxMs    float64 `json:"rttMaxMs"`
	Path        string  `json:"path,omitempty"`
}

type pingWire struct {
	Transmitted *uint32         `json:"transmitted"`
	Received    *uint32         `json:"received"`
	RTTMinMs    *float64        `json:"rttMinMs"`
	RTTAvgMs    *float64        `json:"rttAvgMs"`
	RTTMaxMs    *float64        `json:"rttMaxMs"`
	Path        json.RawMessage `json:"path,omitempty"`
}

// netcheckResult mirrors localapi.NetcheckResult without importing the agent package.
// AB-21: it holds this node's public addresses, so Format and LogValue redact it.
type netcheckResult struct {
	ControllerConnected bool                `json:"controllerConnected"`
	UDP                 string              `json:"udp"`
	IPv4                netcheckFamily      `json:"ipv4"`
	IPv6                netcheckFamily      `json:"ipv6"`
	HomeRelay           string              `json:"homeRelay"`
	HomeRelayState      string              `json:"homeRelayState"`
	Relays              []netcheckRelay     `json:"relays"`
	PortMapping         netcheckPortMapping `json:"portMapping"`
}

func (netcheckResult) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (netcheckResult) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type netcheckFamily struct {
	Mapping string `json:"mapping"`
	Address string `json:"address"`
}

type netcheckRelay struct {
	RelayID   string  `json:"relayID"`
	Home      bool    `json:"home"`
	Answered  bool    `json:"answered"`
	LatencyMS float64 `json:"latencyMs"`
}

type netcheckPortMapping struct {
	Active   bool   `json:"active"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
}

type netcheckWire struct {
	ControllerConnected *bool                    `json:"controllerConnected"`
	UDP                 *string                  `json:"udp"`
	IPv4                *netcheckFamilyWire      `json:"ipv4"`
	IPv6                *netcheckFamilyWire      `json:"ipv6"`
	HomeRelay           *string                  `json:"homeRelay"`
	HomeRelayState      *string                  `json:"homeRelayState"`
	Relays              *[]*netcheckRelayWire    `json:"relays"`
	PortMapping         *netcheckPortMappingWire `json:"portMapping"`
}

type netcheckFamilyWire struct {
	Mapping *string `json:"mapping"`
	Address *string `json:"address"`
}

type netcheckRelayWire struct {
	RelayID   *string  `json:"relayID"`
	Home      *bool    `json:"home"`
	Answered  *bool    `json:"answered"`
	LatencyMS *float64 `json:"latencyMs"`
}

type netcheckPortMappingWire struct {
	Active   *bool   `json:"active"`
	Protocol *string `json:"protocol"`
	Address  *string `json:"address"`
}

func (r Runner) render(c command, b json.RawMessage) int {
	if c.method == "metrics" {
		return r.renderMetrics(c, b)
	}
	if c.method == "ping" {
		var wire pingWire
		if localclient.Decode(b, &wire) != nil || wire.Transmitted == nil || wire.Received == nil || wire.RTTMinMs == nil || wire.RTTAvgMs == nil || wire.RTTMaxMs == nil {
			return r.failure(c.method, 1, "invalid daemon ping response")
		}
		path, ok := decodeOptionalPath(wire.Path, true)
		if !ok {
			return r.failure(c.method, 1, "invalid daemon ping response")
		}
		p := pingResult{Transmitted: *wire.Transmitted, Received: *wire.Received, RTTMinMs: *wire.RTTMinMs, RTTAvgMs: *wire.RTTAvgMs, RTTMaxMs: *wire.RTTMaxMs, Path: path}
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
		fmt.Fprintf(&text, "%s\n%d probes transmitted, %d replies matched\nRTT min/avg/max = %.3f/%.3f/%.3f ms\n", pingHeader(safeText(c.target), p.Path), p.Transmitted, p.Received, p.RTTMinMs, p.RTTAvgMs, p.RTTMaxMs)
		if r.output(diag.Redact(text.String())) != 0 {
			return 1
		}
		return code
	}

	if c.method == "exit" {
		return r.renderExit(c, b)
	}

	if c.method == "netcheck" {
		n, ok := decodeNetcheck(b)
		if !ok {
			return r.failure(c.method, 1, "invalid daemon netcheck response")
		}
		if c.json {
			return r.jsonOutput(n, 0)
		}
		if r.output(netcheckText(n)) != 0 {
			return 1
		}
		return 0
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
	return r.renderOperation(c, s)
}

func (r Runner) renderOperation(c command, s operationResult) int {
	code := 0
	// The state still describes the old keys while the daemon restarts.
	rekeyed := s.Restarting && (c.reauth || c.rotateKey)
	if !rekeyed && (s.State == "disabled" || s.State == "expired" || s.State == "removed") {
		code = 5
	}
	if c.method == "down" && s.State != "down" {
		return r.failure(c.method, 1, "daemon did not confirm overlay down")
	}
	if c.method == "up" && code == 0 && !rekeyed && s.State != "connected" && s.State != "offline-lease" {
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
		text := "Overlay is down (membership preserved)\n"
		if s.ExitSelected {
			text += "An exit node is selected, so internet traffic stays blocked. To send it directly, run: zedhub exit clear\n"
		}
		return r.output(text)
	}
	if rekeyed {
		return r.output("New key accepted. The tunnel reconnects now.\n")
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
		path, ok := decodeOptionalPath(p.Path, false)
		if !ok {
			return nil, false
		}
		out[i] = peerResult{NodeID: p.NodeID, Addresses: addresses, LastHandshake: p.LastHandshake, Path: path}
	}
	return out, true
}

// decodeOptionalPath uses RawMessage so an explicit JSON null is rejected while
// an omitted field remains valid for older daemons (ADR-191, spec 09).
func decodeOptionalPath(raw json.RawMessage, allowMixed bool) (string, bool) {
	if len(raw) == 0 {
		return "", true
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(trimmed, &s) != nil {
		return "", false
	}
	switch s {
	case "direct", "relay", "none":
		return s, true
	case "mixed":
		return s, allowMixed
	default:
		return "", false
	}
}

func pingHeader(target, path string) string {
	switch path {
	case "direct":
		return fmt.Sprintf("PING %s via direct WireGuard:", target)
	case "relay":
		return fmt.Sprintf("PING %s via relayed WireGuard:", target)
	case "mixed":
		return fmt.Sprintf("PING %s via changing paths:", target)
	case "none":
		return fmt.Sprintf("PING %s without a path:", target)
	default:
		return fmt.Sprintf("PING %s:", target)
	}
}

func decodeNetcheck(b json.RawMessage) (netcheckResult, bool) {
	var wire netcheckWire
	if localclient.Decode(b, &wire) != nil ||
		wire.ControllerConnected == nil ||
		wire.UDP == nil ||
		wire.IPv4 == nil || wire.IPv4.Mapping == nil || wire.IPv4.Address == nil ||
		wire.IPv6 == nil || wire.IPv6.Mapping == nil || wire.IPv6.Address == nil ||
		wire.HomeRelay == nil || wire.HomeRelayState == nil ||
		wire.Relays == nil ||
		wire.PortMapping == nil || wire.PortMapping.Active == nil || wire.PortMapping.Protocol == nil || wire.PortMapping.Address == nil {
		return netcheckResult{}, false
	}
	if !validNetcheckUDP(*wire.UDP) || !validNetcheckHomeRelayState(*wire.HomeRelayState) {
		return netcheckResult{}, false
	}
	if (*wire.HomeRelayState == "none") != (*wire.HomeRelay == "") {
		return netcheckResult{}, false
	}
	if *wire.HomeRelay != "" && controlproto.ValidateCanonicalUUID(*wire.HomeRelay) != nil {
		return netcheckResult{}, false
	}
	if !validNetcheckMapping(*wire.IPv4.Mapping) || !validNetcheckMapping(*wire.IPv6.Mapping) {
		return netcheckResult{}, false
	}
	if *wire.IPv4.Address != "" && !validNetcheckAddrPort(*wire.IPv4.Address, 4) {
		return netcheckResult{}, false
	}
	if *wire.IPv6.Address != "" && !validNetcheckAddrPort(*wire.IPv6.Address, 6) {
		return netcheckResult{}, false
	}
	if !validNetcheckPortMapProtocol(*wire.PortMapping.Protocol) {
		return netcheckResult{}, false
	}
	if (*wire.PortMapping.Protocol == "none") != (!*wire.PortMapping.Active) {
		return netcheckResult{}, false
	}
	if *wire.PortMapping.Address != "" && !validNetcheckAddrPort(*wire.PortMapping.Address, 0) {
		return netcheckResult{}, false
	}
	if len(*wire.Relays) > maxNetcheckRelays {
		return netcheckResult{}, false
	}
	relays := make([]netcheckRelay, len(*wire.Relays))
	seen := make(map[string]struct{}, len(*wire.Relays))
	homes := 0
	for i, rw := range *wire.Relays {
		if rw == nil || rw.RelayID == nil || rw.Home == nil || rw.Answered == nil || rw.LatencyMS == nil {
			return netcheckResult{}, false
		}
		if controlproto.ValidateCanonicalUUID(*rw.RelayID) != nil {
			return netcheckResult{}, false
		}
		if _, dup := seen[*rw.RelayID]; dup {
			return netcheckResult{}, false
		}
		seen[*rw.RelayID] = struct{}{}
		if *rw.Home {
			homes++
			if homes > 1 {
				return netcheckResult{}, false
			}
		}
		lat := *rw.LatencyMS
		if math.IsNaN(lat) || math.IsInf(lat, 0) || lat < 0 || math.Signbit(lat) || lat > maxNetcheckLatencyMS {
			return netcheckResult{}, false
		}
		if !*rw.Answered && lat != 0 {
			return netcheckResult{}, false
		}
		relays[i] = netcheckRelay{
			RelayID:   *rw.RelayID,
			Home:      *rw.Home,
			Answered:  *rw.Answered,
			LatencyMS: lat,
		}
	}
	return netcheckResult{
		ControllerConnected: *wire.ControllerConnected,
		UDP:                 *wire.UDP,
		IPv4:                netcheckFamily{Mapping: *wire.IPv4.Mapping, Address: *wire.IPv4.Address},
		IPv6:                netcheckFamily{Mapping: *wire.IPv6.Mapping, Address: *wire.IPv6.Address},
		HomeRelay:           *wire.HomeRelay,
		HomeRelayState:      *wire.HomeRelayState,
		Relays:              relays,
		PortMapping: netcheckPortMapping{
			Active:   *wire.PortMapping.Active,
			Protocol: *wire.PortMapping.Protocol,
			Address:  *wire.PortMapping.Address,
		},
	}, true
}

func validNetcheckUDP(s string) bool {
	switch s {
	case "reachable", "unreachable", "unknown":
		return true
	default:
		return false
	}
}

func validNetcheckHomeRelayState(s string) bool {
	switch s {
	case "connected", "disconnected", "none":
		return true
	default:
		return false
	}
}

func validNetcheckMapping(s string) bool {
	switch s {
	case "indeterminate", "endpoint-independent", "port-dependent", "address-dependent":
		return true
	default:
		return false
	}
}

func validNetcheckPortMapProtocol(s string) bool {
	switch s {
	case "pcp", "nat_pmp", "upnp", "none":
		return true
	default:
		return false
	}
}

func validNetcheckAddrPort(s string, wantFamily int) bool {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || !ap.IsValid() || ap.Port() == 0 || ap.String() != s {
		return false
	}
	addr := ap.Addr()
	if addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	switch wantFamily {
	case 4:
		return addr.Is4()
	case 6:
		return addr.Is6()
	default:
		return addr.Is4() || addr.Is6()
	}
}

func netcheckText(n netcheckResult) string {
	var text strings.Builder
	fmt.Fprintf(&text, "UDP: %s\n", safeText(n.UDP))
	writeNetcheckFamily(&text, "IPv4", n.IPv4)
	writeNetcheckFamily(&text, "IPv6", n.IPv6)
	if n.HomeRelay == "" {
		text.WriteString("Home relay: none\n")
	} else {
		fmt.Fprintf(&text, "Home relay: %s (%s)\n", safeText(n.HomeRelay), safeText(n.HomeRelayState))
	}
	fmt.Fprintf(&text, "Relays (%d):\n", len(n.Relays))
	for _, rel := range n.Relays {
		suffix := ""
		if rel.Home {
			suffix = " (home)"
		}
		if !rel.Answered {
			fmt.Fprintf(&text, "  %s: no answer over UDP%s\n", safeText(rel.RelayID), suffix)
		} else if rel.LatencyMS == 0 {
			fmt.Fprintf(&text, "  %s: answered, time not measured%s\n", safeText(rel.RelayID), suffix)
		} else {
			fmt.Fprintf(&text, "  %s: %.1f ms%s\n", safeText(rel.RelayID), rel.LatencyMS, suffix)
		}
	}
	if !n.PortMapping.Active {
		text.WriteString("Port mapping: none\n")
	} else if n.PortMapping.Address == "" {
		fmt.Fprintf(&text, "Port mapping: %s\n", safeText(n.PortMapping.Protocol))
	} else {
		fmt.Fprintf(&text, "Port mapping: %s, %s\n", safeText(n.PortMapping.Protocol), safeText(n.PortMapping.Address))
	}
	controller := "disconnected"
	if n.ControllerConnected {
		controller = "connected"
	}
	fmt.Fprintf(&text, "Controller: %s\n", controller)
	text.WriteString("These are observations of one check. They do not show which inbound packets the NAT lets through.\n")
	return diag.Redact(text.String())
}

func writeNetcheckFamily(text *strings.Builder, label string, f netcheckFamily) {
	addr := "no address"
	if f.Address != "" {
		addr = safeText(f.Address)
	}
	fmt.Fprintf(text, "%s: %s (mapping: %s)\n", label, addr, safeText(f.Mapping))
}

func decodePending(raw json.RawMessage) (*pendingResult, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var w pendingWire
	if localclient.Decode(trimmed, &w) != nil || w.Reason == nil || w.MachineFingerprint == nil {
		return nil, false
	}
	var state controlv1.EnrollPendingState
	switch *w.Reason {
	case "login":
		state = controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN
	case "approval":
		state = controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL
	case "rejected":
		state = controlv1.EnrollPendingState_ENROLL_PENDING_STATE_REJECTED
	case "expired":
		state = controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED
	default:
		return nil, false
	}
	msg := &controlv1.EnrollPending{State: state}
	if w.UserCode != nil {
		msg.UserCode = *w.UserCode
	}
	if w.LoginOrigin != nil {
		msg.LoginOrigin = *w.LoginOrigin
	}
	if w.ExpiresAtUnix != nil {
		msg.ExpiresAtUnixS = *w.ExpiresAtUnix
	}
	// Reuse controlproto's canonical code and https origin checks (AB-21).
	if controlproto.ValidateEnrollPending(msg) != nil {
		return nil, false
	}
	if !validFingerprint(*w.MachineFingerprint) {
		return nil, false
	}
	return &pendingResult{
		Reason:             *w.Reason,
		UserCode:           msg.UserCode,
		LoginOrigin:        msg.LoginOrigin,
		MachineFingerprint: *w.MachineFingerprint,
		ExpiresAtUnix:      msg.ExpiresAtUnixS,
	}, true
}

func validFingerprint(s string) bool {
	if len(s) != 39 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if i%5 == 4 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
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
	var pending *pendingResult
	if wire.State == "pending" {
		pending, ok = decodePending(wire.Pending)
		if !ok {
			return operationResult{}, false
		}
	} else if len(wire.Pending) != 0 {
		return operationResult{}, false
	}
	res := operationResult{
		State:               wire.State,
		NodeID:              wire.NodeID,
		NetworkID:           wire.NetworkID,
		Addresses:           addresses,
		Pending:             pending,
		ControllerConnected: wire.ControllerConnected,
		GateOpen:            wire.GateOpen,
		LeaseExpires:        wire.LeaseExpires,
		Peers:               peers,
		ExitSelected:        wire.ExitSelected,
	}
	if wire.Restarting != nil {
		res.Restarting = *wire.Restarting
	}
	return res, true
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
	s := statusResult{State: *wire.State, ControllerConnected: *wire.ControllerConnected, NodeID: *wire.NodeID, NetworkID: *wire.NetworkID, Addresses: addresses, GateOpen: *wire.GateOpen, LeaseExpires: *wire.LeaseExpires, Peers: peers,
		Version: wire.Version, KeyExpires: wire.KeyExpires, KeyExpiringSoon: wire.KeyExpiringSoon, KeyChangePending: wire.KeyChangePending, InterfaceName: wire.InterfaceName, DNSState: wire.DNSState, DNSBaseDomain: wire.DNSBaseDomain,
		AdvertisedRoutes: wire.AdvertisedRoutes, AdvertisedState: wire.AdvertisedState, ForwardingOff: wire.ForwardingOff, RouteConflicts: wire.RouteConflicts,
		ExitOffered: wire.ExitOffered, ExitOfferedState: wire.ExitOfferedState, ExitForwardingOff: wire.ExitForwardingOff,
		ExitSelected: wire.ExitSelected, ExitState: wire.ExitState, ExitAllowLAN: wire.ExitAllowLAN, ExitBlockedFamilies: wire.ExitBlockedFamilies, ExitDNS: wire.ExitDNS}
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
	s.Version = safeText(s.Version)
	s.NodeID = safeText(s.NodeID)
	s.NetworkID = safeText(s.NetworkID)
	s.InterfaceName = safeText(s.InterfaceName)
	s.DNSState = safeText(s.DNSState)
	s.DNSBaseDomain = safeText(s.DNSBaseDomain)
	s.AdvertisedState = safeText(s.AdvertisedState)
	s.ExitOfferedState = safeText(s.ExitOfferedState)
	s.ExitSelected = safeText(s.ExitSelected)
	s.ExitState = safeText(s.ExitState)
	for _, list := range [][]string{s.AdvertisedRoutes, s.ForwardingOff, s.RouteConflicts, s.ExitOffered, s.ExitForwardingOff, s.ExitBlockedFamilies, s.ExitDNS} {
		for i := range list {
			list[i] = safeText(list[i])
		}
	}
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

// offerText must not suggest that a route works: approval is up to an administrator.
func offerText(state, approval, feature string) string {
	switch state {
	case "accepted":
		return "the controller has the list; " + approval
	case "refused":
		return "the controller refused the list"
	case "unsupported":
		return "the controller does not support " + feature
	default:
		return "not sent yet"
	}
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
	fmt.Fprintf(&text, "State: %s\nController: %s\nNode ID: %s\nNetwork ID: %s\nAddresses: %s\nPacket gate: %s\nLease expires (Unix seconds): %d\n", s.State, controller, s.NodeID, s.NetworkID, strings.Join(s.Addresses, ", "), gate, s.LeaseExpires)
	if s.Version != "" {
		fmt.Fprintf(&text, "Agent version: %s\n", s.Version)
	}
	if s.KeyExpires > 0 {
		fmt.Fprintf(&text, "Node key expires: %s\n", time.Unix(s.KeyExpires, 0).UTC().Format(time.RFC3339))
	}
	if s.KeyExpiringSoon {
		text.WriteString("The node key expires soon. Renew it with: zedhub up --reauth\n")
	}
	if s.KeyChangePending {
		text.WriteString("New keys wait for the controller to accept them.\n")
	}
	if s.InterfaceName != "" {
		fmt.Fprintf(&text, "Interface: %s\n", s.InterfaceName)
	}
	if s.ExitState != "" && s.DNSState != "" && s.DNSBaseDomain == "" {
		fmt.Fprintf(&text, "DNS through the exit node: %s\n", s.DNSState)
	} else if s.DNSState != "" && s.DNSBaseDomain != "" {
		fmt.Fprintf(&text, "Internal DNS: %s (%s)\n", s.DNSState, s.DNSBaseDomain)
	} else if s.DNSState != "" {
		fmt.Fprintf(&text, "Internal DNS: %s\n", s.DNSState)
	}
	if len(s.AdvertisedRoutes) != 0 {
		fmt.Fprintf(&text, "Offered subnet routes: %s (%s)\n", strings.Join(s.AdvertisedRoutes, ", "), offerText(s.AdvertisedState, "each route needs approval", "subnet routes"))
	}
	if len(s.ForwardingOff) != 0 {
		fmt.Fprintf(&text, "This host does not forward %s. Subnet routes need it: enable forwarding with sysctl.\n", strings.Join(s.ForwardingOff, " and "))
	}
	if len(s.RouteConflicts) != 0 {
		fmt.Fprintf(&text, "Subnet routes not used, because this host is in the same network: %s\n", strings.Join(s.RouteConflicts, ", "))
	}
	writeExitStatus(&text, s)
	fmt.Fprintf(&text, "Peers (%d visible):\n", len(s.Peers))
	for _, peer := range s.Peers {
		if peer.Path != "" {
			fmt.Fprintf(&text, "  %s: %s (last handshake: %d, path: %s)\n", peer.NodeID, strings.Join(peer.Addresses, ", "), peer.LastHandshake, peer.Path)
		} else {
			fmt.Fprintf(&text, "  %s: %s (last handshake: %d)\n", peer.NodeID, strings.Join(peer.Addresses, ", "), peer.LastHandshake)
		}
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
