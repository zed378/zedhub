// Package lifecycle implements sanitized local lifecycle and diagnostic handlers.
package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

// Runtime is the local control seam. Implementations own start/stop concurrency
// and must keep enrollment credentials transient (ADR-032, AB-21).
type Runtime interface {
	Up(ctx context.Context, controllerURL, networkID, preAuthKey string) error
	Down(context.Context) error
}

// LoginRuntime is optional so existing pre-auth-only runtimes keep working.
type LoginRuntime interface {
	UpLogin(ctx context.Context, controllerURL, networkID string, newCode bool) error
}

// ReauthRuntime is optional so existing runtimes keep working (ADR-208).
type ReauthRuntime interface {
	Reauth(ctx context.Context, req localapi.ReauthRequest) error
}

// PendingAbandoner is optional so existing runtimes retain ordinary Up behavior.
// Implementations serialize abandonment against enrollment and refuse enrolled
// nodes with an INVALID_ARGUMENT LocalError (ADR-117, AB-01).
type PendingAbandoner interface {
	AbandonPending(ctx context.Context) error
}

// LocalError lets runtime adapters preserve documented P1-11/P1-12 error
// categories without exposing dependency messages or parsing them (AB-21).
// Unknown codes fail closed as INTERNAL.
type LocalError interface {
	error
	LocalErrorCode() string
}

// StatusProvider returns an already-sanitized, current status view.
type StatusProvider interface {
	Status(context.Context) (Status, error)
}

// PeerDirectory resolves only the current minimal authenticated peer view.
// Implementations must never resolve a name or address outside that view.
type PeerDirectory interface {
	ResolvePeer(context.Context, string) (Peer, bool, error)
}

// Pinger probes only via the owned tunnel and must cancel on down or revocation.
type Pinger interface {
	Probe(context.Context, netip.Addr, ping.Family, uint32, time.Duration) ([]ping.Result, error)
}

// Netchecker runs one bounded check of the own connectivity. It takes no target:
// a caller cannot make the agent probe an address of its choice (AB-07, ADR-191).
type Netchecker interface {
	Netcheck(context.Context) (localapi.NetcheckResult, error)
}

type Metrics interface {
	Metrics(context.Context) (string, error)
}

// ExitSelector changes the exit of this host. It is optional: without it the
// platform cannot use exits (ADR-216).
type ExitSelector interface {
	ListExits() localapi.ExitResult
	SelectExit(context.Context, localapi.ExitRequest) error
	ClearExit(context.Context) error
	// ExitChosen reports that traffic stays blocked while the overlay is down.
	ExitChosen() bool
}

type Dependencies struct {
	Runtime    Runtime
	Status     StatusProvider
	Peers      PeerDirectory
	Pinger     Pinger
	Netchecker Netchecker
	Metrics    Metrics
	Exits      ExitSelector
	Version    string
}

// Handler dispatches the local operations with no raw dependency error or
// credential returned to the socket client (AB-20, AB-21, ADR-099).
type Handler struct {
	deps     Dependencies
	checking atomic.Bool
}

func New(deps Dependencies) (*Handler, error) {
	return &Handler{deps: deps}, nil
}

type Status struct {
	State               string   `json:"state"`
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
	Peers               []StatusPeer `json:"peers"`
}

type StatusPeer struct {
	NodeID        string   `json:"nodeID"`
	Addresses     []string `json:"addresses"`
	LastHandshake int64    `json:"lastHandshake"`
	Path          string   `json:"path,omitempty"` // localapi.PathDirect, PathRelay or PathNone
}

type Peer struct {
	NodeID        string
	Addresses     []netip.Addr
	EchoAddresses []netip.Addr // the addresses that this node may ping
	Active        bool
	Path          string // the path that the next packet to the peer takes
}

type pingRequest struct {
	Target    string `json:"target"`
	Family    string `json:"family,omitempty"`
	Count     uint32 `json:"count,omitempty"`
	TimeoutMS uint32 `json:"timeout_ms,omitempty"`
}

type upResult struct {
	State      string              `json:"state"`
	NodeID     string              `json:"nodeID,omitempty"`
	NetworkID  string              `json:"networkID,omitempty"`
	Addresses  []string            `json:"addresses,omitempty"`
	Pending    *localapi.UpPending `json:"pending,omitempty"`
	Restarting bool                `json:"restarting,omitempty"`
}

type downResult struct {
	State string `json:"state"`
	// ExitSelected says that internet traffic stays blocked (ADR-216).
	ExitSelected bool `json:"exitSelected,omitempty"`
}

type pingResult struct {
	Transmitted uint32  `json:"transmitted"`
	Received    uint32  `json:"received"`
	RTTMinMS    float64 `json:"rttMinMs"`
	RTTAvgMS    float64 `json:"rttAvgMs"`
	RTTMaxMS    float64 `json:"rttMaxMs"`
	Path        string  `json:"path,omitempty"`
}

func (h *Handler) Handle(ctx context.Context, req localapi.Request) (localapi.Response, error) {
	// AB-21/P1-11: erase the borrowed decoded payload even when validation or
	// cancellation prevents dispatch. The socket owner erases its frame copy.
	if req.Method == "up" {
		defer clear(req.Payload)
	}
	if h == nil || ctx == nil || len(req.Payload) > localapi.MaxRequestBytes {
		return failure("INVALID_ARGUMENT"), nil
	}
	if err := ctx.Err(); err != nil {
		return failure("TIMEOUT"), nil
	}
	// AB-04/AB-20: direct calls retain the socket codec's envelope, duplicate-field
	// and malformed Unicode checks before any lifecycle dependency is consulted.
	if err := localapi.ValidateRequest(req); err != nil {
		return failure("INVALID_ARGUMENT"), nil
	}
	switch req.Method {
	case "up":
		return h.up(ctx, req.Payload)
	case "down":
		if err := decodePayload(req.Payload, &struct{}{}); err != nil {
			return failure("INVALID_ARGUMENT"), nil
		}
		if h.deps.Runtime == nil {
			return failure("INTERNAL"), nil
		}
		if err := h.deps.Runtime.Down(ctx); err != nil || ctx.Err() != nil {
			return operationFailure(ctx, err), nil
		}
		return success(downResult{State: "down", ExitSelected: h.deps.Exits != nil && h.deps.Exits.ExitChosen()})
	case "status":
		if err := decodePayload(req.Payload, &struct{}{}); err != nil {
			return failure("INVALID_ARGUMENT"), nil
		}
		if h.deps.Status == nil {
			return failure("INTERNAL"), nil
		}
		status, err := h.deps.Status.Status(ctx)
		if err != nil || ctx.Err() != nil {
			return operationFailure(ctx, err), nil
		}
		// ADR-143: project the process-owned operation even when no enrolled
		// adapter exists yet; no stale overlay authority accompanies it.
		if source, ok := h.deps.Runtime.(interface {
			Snapshot() agentruntime.RuntimeStatus
		}); ok && source.Snapshot().Abandoning {
			status = Status{State: "abandoning", Abandoning: true, Addresses: []string{}, Peers: []StatusPeer{}}
		}
		status.Version = h.deps.Version
		return success(status)
	case "ping":
		return h.ping(ctx, req.Payload)
	case "netcheck":
		if err := decodePayload(req.Payload, &struct{}{}); err != nil {
			return failure("INVALID_ARGUMENT"), nil
		}
		return h.netcheck(ctx)
	case "exit":
		return h.exit(ctx, req.Payload)
	case "metrics":
		if h.deps.Metrics == nil {
			return failure("UNIMPLEMENTED"), nil
		}
		text, err := h.deps.Metrics.Metrics(ctx)
		if err != nil || ctx.Err() != nil {
			return operationFailure(ctx, err), nil
		}
		if len(text) > 64<<10 {
			return failure("INTERNAL"), nil
		}
		return success(localapi.MetricsResult{Text: text})
	default:
		return failure("INVALID_ARGUMENT"), nil
	}
}

// upStatusPollInterval bounds how often up rechecks status after activation
// (initial value, R59 lab finding).
const upStatusPollInterval = 50 * time.Millisecond

func (h *Handler) up(ctx context.Context, raw json.RawMessage) (localapi.Response, error) {
	var request localapi.UpRequest
	if err := decodePayload(raw, &request); err != nil || len(request.ControllerURL) > localapi.MaxControllerURLBytes || len(request.PreauthKey) > localapi.MaxPreauthKeyBytes {
		return failure("INVALID_ARGUMENT"), nil
	}
	if h.deps.Runtime == nil {
		return failure("INTERNAL"), nil
	}
	if request.NewCode && !request.Login {
		return failure("INVALID_ARGUMENT"), nil
	}
	if request.Login && (request.PreauthKey != "" || request.AbandonPending) {
		return failure("INVALID_ARGUMENT"), nil
	}
	reauth := request.Reauth || request.RotateKey
	var reauthReq localapi.ReauthRequest
	if reauth {
		credential := request.PreauthKey
		reauthReq = localapi.ReauthRequest{
			PreauthKey: credential,
			Login:      request.Login,
			NewCode:    request.NewCode,
			RotateOnly: request.RotateKey,
		}
		if request.ControllerURL != "" || request.NetworkID != "" || request.AbandonPending || request.Reauth && request.RotateKey || !reauthReq.Valid() {
			return failure("INVALID_ARGUMENT"), nil
		}
	}
	if request.AbandonPending {
		abandoner, ok := h.deps.Runtime.(PendingAbandoner)
		if !ok || request.PreauthKey == "" {
			return failure("INVALID_ARGUMENT"), nil
		}
		if err := abandoner.AbandonPending(ctx); err != nil || ctx.Err() != nil {
			return operationFailure(ctx, err), nil
		}
	}
	var err error
	if reauth {
		reauthRT, ok := h.deps.Runtime.(ReauthRuntime)
		if !ok {
			return failure("UNIMPLEMENTED"), nil
		}
		err = reauthRT.Reauth(ctx, reauthReq)
		reauthReq.PreauthKey = ""
		request.PreauthKey = ""
		if err == nil {
			// The restart that follows ends this request's context, so neither it
			// nor the status may turn an accepted key into a failure (ADR-208).
			return success(upResult{State: "connecting", Restarting: true})
		}
	} else if request.Login {
		loginRT, ok := h.deps.Runtime.(LoginRuntime)
		if !ok {
			return failure("UNIMPLEMENTED"), nil
		}
		err = loginRT.UpLogin(ctx, request.ControllerURL, request.NetworkID, request.NewCode)
	} else {
		err = h.deps.Runtime.Up(ctx, request.ControllerURL, request.NetworkID, request.PreauthKey)
	}
	var pending *agentruntime.PendingError
	if err != nil && errors.As(err, &pending) && ctx.Err() == nil {
		return pendingResponse(pending), nil
	}
	if err != nil || ctx.Err() != nil {
		return operationFailure(ctx, err), nil
	}
	// ADR-099/P1-12: report the observed runtime state, not an invented "up"
	// state that the CLI cannot interpret as successful activation.
	if h.deps.Status == nil {
		return success(upResult{State: "connecting"})
	}
	// ADR-110: Runtime.Up returns once the packet gate is open, but the status
	// view is published just after the gate opens. Wait, bounded by the request
	// deadline, only while status still says "connecting"; any other state is
	// reported at once so disabled/expired/removed keep their exit codes.
	ticker := time.NewTicker(upStatusPollInterval)
	defer ticker.Stop()
	for {
		status, err := h.deps.Status.Status(ctx)
		if ctx.Err() != nil {
			return failure("NOT_CONNECTED"), nil
		}
		if err != nil {
			return operationFailure(ctx, err), nil
		}
		if status.State != "connecting" {
			return success(upResult{State: status.State, NodeID: status.NodeID, NetworkID: status.NetworkID, Addresses: append([]string(nil), status.Addresses...)})
		}
		select {
		case <-ctx.Done():
			return failure("NOT_CONNECTED"), nil
		case <-ticker.C:
		}
	}
}

func (h *Handler) ping(ctx context.Context, raw json.RawMessage) (localapi.Response, error) {
	var request pingRequest
	if err := decodePayload(raw, &request); err != nil {
		return failure("INVALID_ARGUMENT"), nil
	}
	if request.Target == "" || len(request.Target) > localapi.MaxPeerSelectorBytes {
		return failure("INVALID_ARGUMENT"), nil
	}
	family := ping.IPv4
	switch request.Family {
	case "", "ipv4":
		request.Family = "ipv4"
	case "ipv6":
		family = ping.IPv6
	default:
		return failure("INVALID_ARGUMENT"), nil
	}
	if request.Count == 0 {
		request.Count = ping.DefaultCount
	}
	if request.TimeoutMS == 0 {
		request.TimeoutMS = uint32(ping.DefaultTimeout / time.Millisecond)
	}
	timeout := time.Duration(request.TimeoutMS) * time.Millisecond
	if err := ping.ValidateOptions(request.Count, timeout); err != nil {
		return failure("INVALID_ARGUMENT"), nil
	}
	if h.deps.Status == nil || h.deps.Peers == nil || h.deps.Pinger == nil {
		return failure("INTERNAL"), nil
	}
	status, err := h.deps.Status.Status(ctx)
	if err != nil || ctx.Err() != nil {
		return operationFailure(ctx, err), nil
	}
	if !status.GateOpen {
		return failure("GATE_CLOSED"), nil
	}
	peer, found, err := h.deps.Peers.ResolvePeer(ctx, request.Target)
	if err != nil || ctx.Err() != nil {
		return operationFailure(ctx, err), nil
	}
	if !found || !peer.Active {
		return failure("PEER_NOT_FOUND"), nil
	}
	var target netip.Addr
	for _, candidate := range peer.Addresses {
		if !validTarget(candidate) || candidate.Is4() != (family == ping.IPv4) {
			continue
		}
		target = candidate
		break
	}
	if !target.IsValid() {
		return failure("PEER_NOT_FOUND"), nil
	}
	// A policy can permit echo in one address family alone (ADR-202).
	if !slices.Contains(peer.EchoAddresses, target) {
		return failure("POLICY_DENIED"), nil
	}
	results, err := h.deps.Pinger.Probe(ctx, target, family, request.Count, timeout)
	if err != nil || ctx.Err() != nil || len(results) != int(request.Count) {
		return operationFailure(ctx, err), nil
	}
	after, _, err := h.deps.Peers.ResolvePeer(ctx, request.Target)
	if err != nil || ctx.Err() != nil {
		return operationFailure(ctx, err), nil
	}
	result := summarize(results)
	result.Path = pingPath(peer.Path, after.Path)
	return success(result)
}

// pingPath combines the paths before and after the probes. A path that appeared or
// went away during the run is the only one that can have carried an answer.
func pingPath(before, after string) string {
	known := func(path string) bool { return path != "" && path != localapi.PathNone }
	switch {
	case !known(before) && !known(after):
		return localapi.PathNone
	case !known(before) || before == after:
		return after
	case !known(after):
		return before
	default:
		return localapi.PathMixed
	}
}

func (h *Handler) exit(ctx context.Context, raw json.RawMessage) (localapi.Response, error) {
	req, err := localapi.DecodeExitRequest(raw)
	if err != nil {
		return failure("INVALID_ARGUMENT"), nil
	}
	if h.deps.Exits == nil {
		return failure("UNIMPLEMENTED"), nil
	}
	switch req.Action {
	case localapi.ExitSet:
		err = h.deps.Exits.SelectExit(ctx, req)
	case localapi.ExitClear:
		err = h.deps.Exits.ClearExit(ctx)
	}
	if err != nil {
		return operationFailure(ctx, err), nil
	}
	return success(h.deps.Exits.ListExits())
}

// netcheck runs one check at a time, so that callers cannot multiply the probes
// (AB-07).
func (h *Handler) netcheck(ctx context.Context) (localapi.Response, error) {
	if h.deps.Netchecker == nil {
		return failure("INTERNAL"), nil
	}
	if !h.checking.CompareAndSwap(false, true) {
		return failure("BUSY"), nil
	}
	defer h.checking.Store(false)
	result, err := h.deps.Netchecker.Netcheck(ctx)
	if err != nil || ctx.Err() != nil {
		return operationFailure(ctx, err), nil
	}
	if result.Relays == nil {
		result.Relays = []localapi.NetcheckRelay{}
	}
	return success(result)
}

func summarize(results []ping.Result) pingResult {
	result := pingResult{Transmitted: uint32(len(results))} // #nosec G115 -- the caller requires len(results) == the validated count.
	var total time.Duration
	var minRTT, maxRTT time.Duration
	for _, probe := range results {
		if probe.Status != ping.StatusOK {
			continue
		}
		if probe.RTT < 0 {
			continue
		}
		if result.Received == 0 || probe.RTT < minRTT {
			minRTT = probe.RTT
		}
		if result.Received == 0 || probe.RTT > maxRTT {
			maxRTT = probe.RTT
		}
		result.Received++
		total += probe.RTT
	}
	if result.Received > 0 {
		result.RTTMinMS = float64(minRTT) / float64(time.Millisecond)
		result.RTTAvgMS = float64(total) / float64(result.Received) / float64(time.Millisecond)
		result.RTTMaxMS = float64(maxRTT) / float64(time.Millisecond)
	}
	return result
}

func validTarget(addr netip.Addr) bool {
	return addr.IsValid() && !addr.Is4In6() && addr.Zone() == "" && addr.IsGlobalUnicast()
}

func decodePayload(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if len(raw) > localapi.MaxRequestBytes {
		return localapi.ErrFrameTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return localapi.ErrInvalidRequest
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return localapi.ErrInvalidRequest
	}
	return nil
}

func pendingResponse(p *agentruntime.PendingError) localapi.Response {
	if p == nil {
		return failure("INTERNAL")
	}
	switch p.Reason {
	case "login", "approval", "rejected", "expired":
	default:
		return failure("INTERNAL")
	}
	resp, err := success(upResult{
		State: "pending",
		Pending: &localapi.UpPending{
			Reason:             p.Reason,
			UserCode:           p.UserCode,
			LoginOrigin:        p.LoginOrigin,
			MachineFingerprint: p.MachineFingerprint,
			ExpiresAtUnix:      p.ExpiresAtUnix,
		},
	})
	if err != nil {
		return failure("INTERNAL")
	}
	return resp
}

func success(value any) (localapi.Response, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > localapi.MaxResponseBytes {
		return failure("INTERNAL"), nil
	}
	return localapi.Response{Version: localapi.ProtocolVersion, OK: true, Payload: data}, nil
}

func operationFailure(ctx context.Context, err error) localapi.Response {
	// ADR-110: a readiness deadline leaves the process trying to connect. Keep
	// that outcome distinct from cancellation of other local operations.
	var coded LocalError
	if errors.Is(err, agentruntime.ErrNotConnected) || errors.As(err, &coded) && coded.LocalErrorCode() == "NOT_CONNECTED" {
		return failure("NOT_CONNECTED")
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return failure("TIMEOUT")
	}
	if errors.As(err, &coded) {
		// P1-11 section 9: only approved machine codes cross the socket boundary.
		switch code := coded.LocalErrorCode(); code {
		case "NOT_ENROLLED", "ENROLLMENT_FAILED", "CONTROLLER_UNREACHABLE", "PERMISSION_DENIED", "INVALID_ARGUMENT", "UNIMPLEMENTED", "PEER_NOT_FOUND", "POLICY_DENIED", "GATE_CLOSED", "TIMEOUT", "BUSY", "INTERNAL",
			localapi.CodeExitOffered, localapi.CodeDNSRequired, localapi.CodeDNSNotManaged:
			return failure(code)
		}
	}
	return failure("INTERNAL")
}

func failure(code string) localapi.Response {
	message := "local operation failed"
	if code == "PEER_NOT_FOUND" || code == "POLICY_DENIED" {
		message = "peer is not authorized"
	}
	if code == "INVALID_ARGUMENT" {
		message = "invalid local request"
	}
	if code == "TIMEOUT" {
		message = "local operation canceled"
	}
	return localapi.ErrorResponse(code, message)
}
