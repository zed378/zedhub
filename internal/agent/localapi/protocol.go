// Package localapi implements the restricted host-local control protocol for zedhubd.
package localapi

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	ProtocolVersion       uint32 = 1
	MaxRequestBytes              = 64 << 10
	MaxResponseBytes             = 1 << 20
	MaxPeerSelectorBytes         = 256
	MaxControllerURLBytes        = 2048
	MaxPreauthKeyBytes           = 128
	maxErrorMessageBytes         = 512
)

var (
	ErrFrameTooLarge  = errors.New("local request or response exceeds size limit")
	ErrInvalidFrame   = errors.New("invalid local request frame")
	ErrInvalidRequest = errors.New("invalid local request")
)

// Request is the versioned local RPC envelope. Payload is method-specific JSON.
type Request struct {
	Version uint32          `json:"version"`
	Method  string          `json:"method"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// AB-21: raw payloads may contain credentials; JSON encoding is transport only.
func (Request) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Request) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type RPCError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is intentionally limited to sanitized operational data supplied by the backend.
type Response struct {
	Version uint32          `json:"version"`
	OK      bool            `json:"ok"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type UpRequest struct {
	ControllerURL  string `json:"controller_url,omitempty"`
	NetworkID      string `json:"network,omitempty"`
	PreauthKey     string `json:"preauth_key,omitempty"`
	AbandonPending bool   `json:"abandon_pending,omitempty"`
	Login          bool   `json:"login,omitempty"`
	NewCode        bool   `json:"new_code,omitempty"`
	Reauth         bool   `json:"reauth,omitempty"`
	RotateKey      bool   `json:"rotate_key,omitempty"`
}

// UpPending describes an enroll_pending result returned by up.
// AB-21: diagnostic formatting never exposes UserCode.
type UpPending struct {
	Reason             string `json:"reason"`
	UserCode           string `json:"user_code,omitempty"`
	LoginOrigin        string `json:"login_origin,omitempty"`
	MachineFingerprint string `json:"machine_fingerprint"`
	ExpiresAtUnix      int64  `json:"expires_at_unix,omitempty"`
}

func (UpPending) String() string             { return diag.Redacted }
func (UpPending) GoString() string           { return diag.Redacted }
func (UpPending) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (UpPending) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// AB-21: decoded credentials and controller routes never belong in diagnostics.
func (UpRequest) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (UpRequest) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type DownRequest struct{}
type StatusRequest struct{}

type MetricsResult struct {
	Text string `json:"text"`
}

// StatusResult is the secret-free operational status payload defined by ADR-099.
type StatusResult struct {
	State string `json:"state"`
	// Version is the program that runs, which an update compares (ADR-234).
	Version             string   `json:"version,omitempty"`
	Abandoning          bool     `json:"abandoning,omitempty"`
	ControllerConnected bool     `json:"controllerConnected"`
	NodeID              string   `json:"nodeID"`
	NetworkID           string   `json:"networkID"`
	Addresses           []string `json:"addresses"`
	GateOpen            bool     `json:"gateOpen"`
	LeaseExpires        int64    `json:"leaseExpires"`
	// KeyExpires is the end of the node key in Unix seconds, or 0 while unknown.
	KeyExpires       int64 `json:"keyExpires,omitempty"`
	KeyExpiringSoon  bool  `json:"keyExpiringSoon,omitempty"`
	KeyChangePending bool  `json:"keyChangePending,omitempty"`
	// InterfaceName is what the system calls the tunnel. Linux always uses the
	// configured name and leaves it out.
	InterfaceName string `json:"interfaceName,omitempty"`
	// DNSState is empty while the overlay is down (ADR-209).
	DNSState      string `json:"dnsState,omitempty"`
	DNSBaseDomain string `json:"dnsBaseDomain,omitempty"`
	// Subnet routes (ADR-214): what this node offers, whether the controller took
	// the list, the families that the kernel does not forward, and the approved
	// routes that overlap a network of this host.
	AdvertisedRoutes []string `json:"advertisedRoutes,omitempty"`
	AdvertisedState  string   `json:"advertisedState,omitempty"`
	ForwardingOff    []string `json:"forwardingOff,omitempty"`
	RouteConflicts   []string `json:"routeConflicts,omitempty"`
	// Exit nodes (ADR-216): what this node offers, and the exit that its user
	// selected. ExitState is empty without a choice.
	ExitOffered         []string     `json:"exitOffered,omitempty"`
	ExitOfferedState    string       `json:"exitOfferedState,omitempty"`
	ExitForwardingOff   []string     `json:"exitForwardingOff,omitempty"`
	ExitSelected        string       `json:"exitSelected,omitempty"`
	ExitState           string       `json:"exitState,omitempty"`
	ExitAllowLAN        bool         `json:"exitAllowLAN,omitempty"`
	ExitBlockedFamilies []string     `json:"exitBlockedFamilies,omitempty"`
	ExitDNS             []string     `json:"exitDNS,omitempty"`
	Peers               []PeerStatus `json:"peers"`
}

// PeerStatus contains only peers already present in the authorized netmap.
type PeerStatus struct {
	NodeID        string   `json:"nodeID"`
	Addresses     []string `json:"addresses"`
	LastHandshake int64    `json:"lastHandshake"`
	Path          string   `json:"path,omitempty"`
}

// Path kinds of PeerStatus and PingResult (ADR-191). They never name the relay
// or the address of the peer.
const (
	PathDirect = "direct"
	PathRelay  = "relay"
	PathNone   = "none"
	PathMixed  = "mixed" // only in PingResult: the path changed during the run
)

type PingRequest struct {
	Target    string `json:"target"`
	Family    string `json:"family,omitempty"`
	Count     uint32 `json:"count,omitempty"`
	TimeoutMS uint32 `json:"timeout_ms,omitempty"`
}

// PingResult contains the transmission counts and round-trip timings in ms.
type PingResult struct {
	Transmitted uint32  `json:"transmitted"`
	Received    uint32  `json:"received"`
	RTTMinMS    float64 `json:"rttMinMs"`
	RTTAvgMS    float64 `json:"rttAvgMs"`
	RTTMaxMS    float64 `json:"rttMaxMs"`
	Path        string  `json:"path,omitempty"`
}

// NetcheckResult describes one STUN round to the relays of the installed view
// (ADR-191). It holds addresses of this node, so it must never be logged (AB-21).
type NetcheckResult struct {
	ControllerConnected bool                `json:"controllerConnected"`
	UDP                 string              `json:"udp"` // reachable, unreachable or unknown (no STUN server)
	IPv4                NetcheckFamily      `json:"ipv4"`
	IPv6                NetcheckFamily      `json:"ipv6"`
	HomeRelay           string              `json:"homeRelay"`      // relay ID, empty without a home relay
	HomeRelayState      string              `json:"homeRelayState"` // connected, disconnected or none
	Relays              []NetcheckRelay     `json:"relays"`
	PortMapping         NetcheckPortMapping `json:"portMapping"`
}

// Values of NetcheckResult.UDP and NetcheckResult.HomeRelayState.
const (
	UDPReachable      = "reachable"
	UDPUnreachable    = "unreachable"
	UDPUnknown        = "unknown"
	RelayConnected    = "connected"
	RelayDisconnected = "disconnected"
	RelayNone         = "none"
)

// NetcheckFamily is what the round observed for one address family. Mapping is
// indeterminate, endpoint-independent, port-dependent or address-dependent.
type NetcheckFamily struct {
	Mapping string `json:"mapping"`
	Address string `json:"address"` // public address and port, or empty
}

// NetcheckRelay is the answer of one relay. LatencyMS is 0 when the round gave no
// usable time, also when the relay answered a retransmission.
type NetcheckRelay struct {
	RelayID   string  `json:"relayID"`
	Home      bool    `json:"home"`
	Answered  bool    `json:"answered"`
	LatencyMS float64 `json:"latencyMs"`
}

// NetcheckPortMapping is the mapping on the local router (ADR-187).
type NetcheckPortMapping struct {
	Active   bool   `json:"active"`
	Protocol string `json:"protocol"` // pcp, nat_pmp, upnp or none
	Address  string `json:"address"`
}

func (NetcheckResult) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (NetcheckResult) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

var allowedMethods = map[string]bool{"up": true, "down": true, "status": true, "ping": true, "netcheck": true, "metrics": true, "exit": true}

func ReadFrame(r io.Reader, max uint32) ([]byte, error) {
	if max == 0 {
		max = MaxRequestBytes
	}
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, ErrInvalidFrame
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > max {
		return nil, ErrFrameTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		clear(b) // AB-21: a truncated or canceled read can already hold a credential.
		return nil, ErrInvalidFrame
	}
	return b, nil
}

func WriteFrame(w io.Writer, payload []byte, max uint32) error {
	if max == 0 {
		max = MaxResponseBytes
	}
	if len(payload) == 0 || uint64(len(payload)) > uint64(max) {
		return ErrFrameTooLarge
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload))) // #nosec G115 -- len(payload) is bounded above by max, a uint32 (AB-04)
	if n, err := w.Write(header[:]); err != nil {
		return err
	} else if n != len(header) {
		return io.ErrShortWrite
	}
	n, err := w.Write(payload)
	if err == nil && n != len(payload) {
		return io.ErrShortWrite
	}
	return err
}

func DecodeRequest(data []byte) (Request, error) {
	if len(data) == 0 || len(data) > MaxRequestBytes {
		return Request{}, ErrFrameTooLarge
	}
	if err := strictjson.Check(data); err != nil {
		return Request{}, ErrInvalidRequest
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var req Request
	decoded := false
	defer func() {
		// AB-21: rejected requests can already contain a decoded credential.
		if !decoded {
			clear(req.Payload)
		}
	}()
	if err := dec.Decode(&req); err != nil {
		return Request{}, ErrInvalidRequest
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Request{}, ErrInvalidRequest
	}
	if err := ValidateRequest(req); err != nil {
		return Request{}, err
	}
	decoded = true
	return req, nil
}

func EncodeResponse(resp Response) ([]byte, error) {
	if resp.Version == 0 {
		resp.Version = ProtocolVersion
	}
	if resp.Version != ProtocolVersion {
		return nil, ErrInvalidRequest
	}
	if resp.OK && resp.Error != nil || !resp.OK && resp.Error == nil {
		return nil, ErrInvalidRequest
	}
	b, err := json.Marshal(resp)
	if err != nil || len(b) > MaxResponseBytes {
		return nil, ErrFrameTooLarge
	}
	return b, err
}

func ValidateRequest(req Request) error {
	if req.Version != ProtocolVersion {
		return fmt.Errorf("%w: protocol version", ErrInvalidRequest)
	}
	if !allowedMethods[req.Method] {
		return fmt.Errorf("%w: method", ErrInvalidRequest)
	}
	if len(req.Payload) == 0 {
		req.Payload = []byte(`{}`)
	}
	switch req.Method {
	case "up":
		var p UpRequest
		if err := decodePayload(req.Payload, &p); err != nil {
			return err
		}
		if len(p.ControllerURL) > MaxControllerURLBytes || len(p.PreauthKey) > MaxPreauthKeyBytes {
			return ErrFrameTooLarge
		}
		if p.NetworkID != "" && controlproto.ValidateCanonicalUUID(p.NetworkID) != nil {
			return ErrInvalidRequest
		}
		if p.NewCode && !p.Login {
			return ErrInvalidRequest
		}
		if p.Login && (p.PreauthKey != "" || p.AbandonPending) {
			return ErrInvalidRequest
		}
		if p.Reauth || p.RotateKey {
			if p.ControllerURL != "" || p.NetworkID != "" || p.AbandonPending || p.Reauth && p.RotateKey {
				return ErrInvalidRequest
			}
			credential := p.PreauthKey
			rr := ReauthRequest{
				PreauthKey: credential,
				Login:      p.Login,
				NewCode:    p.NewCode,
				RotateOnly: p.RotateKey,
			}
			if !rr.Valid() {
				return ErrInvalidRequest
			}
		}
	case "down", "status", "netcheck", "metrics":
		var p struct{}
		if err := decodePayload(req.Payload, &p); err != nil {
			return err
		}
	case "ping":
		_, err := DecodePingRequest(req.Payload)
		return err
	case "exit":
		_, err := DecodeExitRequest(req.Payload)
		return err
	}
	return nil
}

// DecodePingRequest strictly decodes a ping payload and applies the ADR-099
// IPv4 default before callers select an address family.
func DecodePingRequest(data []byte) (PingRequest, error) {
	if len(data) == 0 || len(data) > MaxRequestBytes {
		return PingRequest{}, ErrFrameTooLarge
	}
	var p PingRequest
	if err := decodePayload(data, &p); err != nil {
		return PingRequest{}, err
	}
	if p.Family == "" {
		p.Family = "ipv4"
	}
	if p.Family != "ipv4" && p.Family != "ipv6" {
		return PingRequest{}, ErrInvalidRequest
	}
	if len(p.Target) == 0 || len(p.Target) > MaxPeerSelectorBytes || p.Count > 20 || p.TimeoutMS > 10000 || (p.TimeoutMS != 0 && p.TimeoutMS < 100) {
		return PingRequest{}, ErrInvalidRequest
	}
	return p, nil
}

func decodePayload(data []byte, dst any) error {
	// P1-11 section 09 requires object payloads. encoding/json accepts null
	// into a struct without error, which would dispatch an empty command (AB-04).
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return ErrInvalidRequest
	}
	if err := strictjson.Check(data); err != nil {
		return ErrInvalidRequest
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return ErrInvalidRequest
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ErrInvalidRequest
	}
	return nil
}

func ErrorResponse(code string, message string) Response {
	// Messages are supplied by callers as already sanitized text. Keep this helper
	// deliberately terse so raw request payloads and secrets are never echoed.
	message = strings.TrimSpace(message)
	upper := strings.ToUpper(message)
	if message == "" || len(message) > maxErrorMessageBytes || strings.Contains(upper, "SECRET") || strings.Contains(upper, "PRIVATE KEY") || strings.Contains(upper, "PREAUTH") || strings.Contains(upper, "TOKEN") {
		message = "local operation failed"
	}
	return Response{Version: ProtocolVersion, Error: &RPCError{Code: code, Message: message}}
}
