package ping

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// MaxConcurrentProbes reuses the P1-11 section 07 local socket connection
// budget (16, initial value), including callers outside the socket server.
const MaxConcurrentProbes = 16

var (
	ErrProbeBusy         = errors.New("echo probe capacity exhausted")
	ErrProbeUnauthorized = errors.New("echo probe is not authorized")
)

// Authorization supplies the current installed, authenticated outbound echo
// grant (ADR-055). ProbeContext must reject a closed gate or absent grant and
// return a context whose deadline is no later than the installed validity
// cutoff. Its owner must cancel it on down, detach, rejection, revocation or
// grant replacement; controller disconnection alone preserves a valid lease
// (ADR-045). Do not derive authorization from cached diagnostic status.
type Authorization interface {
	ProbeContext(context.Context, netip.Addr) (context.Context, error)
}

// Adapter implements lifecycle.Pinger without depending on lifecycle. It owns
// no background loop; request, installed authorization and runtime lifetime
// cancellation all stop the bound probe (P1-10/P1-12, AB-05).
type Adapter struct {
	lifetime context.Context
	ifname   func() string
	auth     Authorization
	slots    chan struct{}
	probe    func(context.Context, string, netip.Addr, uint32, time.Duration) ([]Result, error)
}

// NewAdapter requires the verified owned tunnel name; it chooses no production
// interface name (PG-32). Cancel lifetime before runtime teardown. Authorization
// remains responsible for per-peer invalidation within that runtime lifetime.
// ifname is asked for each probe, because macOS names the tunnel when it starts.
func NewAdapter(lifetime context.Context, ifname func() string, auth Authorization) (*Adapter, error) {
	if ifname == nil || !validInterface(ifname()) {
		return nil, ErrInterfaceRequired
	}
	if lifetime == nil || auth == nil {
		return nil, ErrInvalidOptions
	}
	return &Adapter{
		lifetime: lifetime, ifname: ifname, auth: auth,
		slots: make(chan struct{}, MaxConcurrentProbes), probe: ProbeOnInterface,
	}, nil
}

// Probe refuses overload immediately, with no waiting queue or socket fallback
// (P1-11 section 05). Raw authorization and OS errors never cross this boundary
// (AB-21). The existing bounded, fuzzed reply parser remains the only parser.
func (a *Adapter) Probe(ctx context.Context, target netip.Addr, family Family, count uint32, timeout time.Duration) ([]Result, error) {
	if a == nil || a.lifetime == nil || a.auth == nil || ctx == nil {
		return nil, ErrInvalidOptions
	}
	if err := ValidateOptions(count, timeout); err != nil {
		return nil, err
	}
	if !validTarget(target) {
		return nil, ErrInvalidTarget
	}
	if family != IPv4 && family != IPv6 || target.Is4() != (family == IPv4) {
		return nil, ErrInvalidOptions
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := a.lifetime.Err(); err != nil {
		return nil, err
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		return nil, ErrProbeBusy
	}
	ctx, cancel := context.WithTimeout(ctx, MaxRunDuration)
	defer cancel()
	stopLifetime := context.AfterFunc(a.lifetime, cancel)
	defer stopLifetime()
	scope, err := a.auth.ProbeContext(ctx, target)
	if err != nil || scope == nil {
		return nil, ErrProbeUnauthorized
	}
	deadline, bounded := scope.Deadline()
	if !bounded || scope.Err() != nil {
		return nil, ErrProbeUnauthorized
	}
	ctx, cancelScope := context.WithDeadline(ctx, deadline)
	defer cancelScope()
	stopScope := context.AfterFunc(scope, cancelScope)
	defer stopScope()
	if ctx.Err() != nil || a.lifetime.Err() != nil || scope.Err() != nil {
		return nil, ErrProbeUnauthorized
	}
	results, err := a.probe(ctx, a.ifname(), target, count, timeout)
	// Preserve expiry rather than reporting callback cancellation when both
	// the authorization deadline and its cancellation callback fire (AB-05).
	if scope.Err() != nil {
		return results, scope.Err()
	}
	if a.lifetime.Err() != nil {
		return results, a.lifetime.Err()
	}
	if ctx.Err() != nil {
		return results, ctx.Err()
	}
	if errors.Is(err, ErrUnsupported) {
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, ErrProbeFailed
	}
	return results, nil
}
