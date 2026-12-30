//go:build windows || darwin

package wg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// hostNetwork is what the manager changes in the system. Every call names the
// adapter of the agent, by its LUID on Windows and its interface index on macOS,
// and nothing else is ever changed.
type hostNetwork interface {
	// exists reports whether an adapter has this name.
	exists(name string) (bool, error)
	// prepare turns off everything that the system does on a new adapter by itself.
	prepare(ctx context.Context, id uint64, mtu uint32) error
	// ready checks what prepare did.
	ready(id uint64, mtu uint32) error
	addrs(id uint64) ([]netip.Prefix, error)
	addAddr(id uint64, p netip.Prefix) error
	delAddr(id uint64, p netip.Prefix) error
	routes(id uint64) ([]netip.Prefix, error)
	addRoute(id uint64, p netip.Prefix) error
	delRoute(id uint64, p netip.Prefix) error
	// others returns the networks of the other connected adapters, and their
	// routes to a part of one of the subnets.
	others(id uint64, subnets []netip.Prefix) ([]netip.Prefix, error)
}

// Manager runs wireguard-go on a Wintun or utun adapter and owns its addresses
// and routes (ADR-218, ADR-223). WireGuard is configured inside the process, so there is no
// control pipe that another program could use. It has no SetExit, and the agent
// refuses every exit command because of that (PG-62).
type Manager struct {
	mu     operationMutex
	ifname string
	wrap   func(tun.Device) tun.Device
	open   func(name string, mtu int) (dev tun.Device, actual string, id uint64, err error)
	bind   func() conn.Bind
	host   hostNetwork

	id        uint64
	adapter   atomic.Pointer[string]
	wgDev     *device.Device
	muxBind   atomic.Pointer[MuxBind]
	pinned    map[wgtypes.Key]bool
	pathState peerPathState

	// Routes of the last Apply. RefreshRoutes checks them again after a network change.
	hostRoutes, subnetRoutes []netip.Prefix
	conflicts                atomic.Pointer[[]netip.Prefix]
}

var _ Dataplane = (*Manager)(nil)

// NewManager validates the configuration and changes nothing.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if err := filter.ValidateInterfaceName(cfg.InterfaceName); err != nil {
		return nil, err
	}
	if cfg.Backend != BackendUserspace {
		return nil, fmt.Errorf("%w: unsupported backend %d", ErrInvalidConfig, cfg.Backend)
	}
	if cfg.ListenPort < 0 || cfg.ListenPort > 65535 {
		return nil, fmt.Errorf("%w: invalid listen port", ErrInvalidConfig)
	}
	if cfg.Wrap == nil { // Hard rule 5: no adapter without a filter.
		return nil, fmt.Errorf("%w: missing packet filter", ErrInvalidConfig)
	}
	return &Manager{ifname: cfg.InterfaceName, wrap: cfg.Wrap, open: openAdapter, bind: conn.NewStdNetBind, host: newHostNetwork()}, nil
}

// Close has nothing to release: only Teardown ends the adapter.
func (*Manager) Close() error { return nil }

func (m *Manager) lock(ctx context.Context) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return err
	}
	return nil
}

// EnsureDevice creates the adapter, or keeps the one of this process. An adapter
// of a dead process disappears by itself, so any other one with this name belongs
// to somebody else.
func (m *Manager) EnsureDevice(ctx context.Context, _ bool) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if m.wgDev != nil {
		return nil
	}
	if choosesAdapterName {
		err := m.waitAbsent(ctx, m.ifname)
		if errors.Is(err, errStillPresent) {
			return fmt.Errorf("%w: adapter %s already exists", ErrOwnershipCollision, m.ifname)
		}
		if err != nil {
			return err
		}
	}
	adapter, name, id, err := m.open(m.ifname, TunnelMTU)
	if err != nil {
		return err
	}
	if err := m.host.prepare(ctx, id, TunnelMTU); err != nil {
		return errors.Join(fmt.Errorf("prepare adapter: %w", err), adapter.Close())
	}
	mux := NewMuxBind(m.bind())
	m.wgDev = device.NewDevice(m.wrap(adapter), mux, device.NewLogger(device.LogLevelSilent, ""))
	// See the Linux manager: inbound packets must not move a path endpoint.
	m.wgDev.DisableSomeRoamingForBrokenMobileSemantics()
	m.id = id
	m.muxBind.Store(mux)
	m.adapter.Store(&name)
	avoidTunnel(id)
	return nil
}

var errStillPresent = errors.New("wg: adapter still present")

func (m *Manager) waitAbsent(ctx context.Context, name string) error {
	deadline := time.Now().Add(2 * time.Second) // initial value
	for {
		found, err := m.host.exists(name)
		if err != nil {
			return fmt.Errorf("query adapter: %w", err)
		}
		if !found {
			return nil
		}
		if time.Now().After(deadline) {
			return errStillPresent
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// AdapterName returns the name that the adapter has in the system, or an empty
// string without an adapter. It differs from the configured name on macOS.
func (m *Manager) AdapterName() string {
	if name := m.adapter.Load(); name != nil {
		return *name
	}
	return ""
}

// MuxBind returns the shared socket of the running device, or nil (P2-01).
func (m *Manager) MuxBind() *MuxBind { return m.muxBind.Load() }

// SupportsPeerPaths reports whether the manager supports path-managed WireGuard peers.
func (m *Manager) SupportsPeerPaths() bool { return m != nil }

func (m *Manager) ownedLocked(spec *DeviceSpec) error {
	if m.wgDev == nil {
		return fmt.Errorf("%w: manager has no adapter", ErrOwnershipCollision)
	}
	if spec == nil {
		return nil
	}
	if err := ValidateDeviceSpec(*spec); err != nil {
		return err
	}
	if slices.ContainsFunc(spec.Peers, func(p admission.WireGuardPeer) bool { return len(p.ExitRoutes) != 0 }) {
		return fmt.Errorf("%w: no exit on this system", ErrInvalidConfig) // PG-62
	}
	return checkPathManagedSupport(BackendUserspace, m.MuxBind(), spec.Peers)
}

// Apply installs exactly the keys, peers, addresses and routes of the view.
func (m *Manager) Apply(ctx context.Context, spec DeviceSpec) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.ownedLocked(&spec); err != nil {
		return err
	}
	current, err := readDevice(m.wgDev)
	if err != nil {
		return err
	}
	var extra wgtypes.Config
	if current.PublicKey != wgtypes.Key(spec.PublicKey) {
		raw, _ := spec.PrivateKey.copyBytes()
		key := wgtypes.Key(raw)
		clear(raw[:])
		defer clear(key[:])
		extra.PrivateKey = &key
	}
	if spec.ListenPort > 0 && current.ListenPort != spec.ListenPort {
		extra.ListenPort = &spec.ListenPort
	}
	configure := func(cfg wgtypes.Config) error { return configureDevice(m.wgDev, cfg) }
	if m.pinned, err = m.pathState.planAndApply(current.Peers, spec.Peers, m.pinned, m.MuxBind(), extra, configure); err != nil {
		return err
	}
	if err := reconcile(m.id, spec.SelfAddresses, m.host.addrs, m.host.addAddr, m.host.delAddr); err != nil {
		return fmt.Errorf("addresses: %w", err)
	}
	m.hostRoutes, m.subnetRoutes = desiredPeerRoutes(spec.Peers)
	if err := m.reconcileRoutesLocked(); err != nil {
		return err
	}
	if err := m.wgDev.Up(); err != nil {
		return fmt.Errorf("start wireguard: %w", errDevice)
	}
	return nil
}

func reconcile(id uint64, want []netip.Prefix, list func(uint64) ([]netip.Prefix, error), add, del func(uint64, netip.Prefix) error) error {
	have, err := list(id)
	if err != nil {
		return err
	}
	wanted, present := prefixSet(want), prefixSet(have)
	for p := range present {
		if _, keep := wanted[p]; !keep {
			if err := del(id, p); err != nil {
				return err
			}
		}
	}
	for p := range wanted {
		if _, ok := present[p]; !ok {
			if err := add(id, p); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) reconcileRoutesLocked() error {
	subnets, conflicts := m.subnetRoutes, []netip.Prefix(nil)
	if len(subnets) != 0 {
		local, err := m.host.others(m.id, subnets)
		if err != nil {
			return fmt.Errorf("networks of the host: %w", err)
		}
		subnets, conflicts = splitLocalConflicts(subnets, local)
	}
	if err := reconcile(m.id, slices.Concat(m.hostRoutes, subnets), m.host.routes, m.host.addRoute, m.host.delRoute); err != nil {
		return fmt.Errorf("routes: %w", err)
	}
	m.conflicts.Store(&conflicts)
	return nil
}

// RefreshRoutes compares the installed subnet routes with the networks that the
// host is in now (ADR-214 point 2).
func (m *Manager) RefreshRoutes(ctx context.Context) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if len(m.subnetRoutes) == 0 || m.wgDev == nil {
		return nil
	}
	return m.reconcileRoutesLocked()
}

// RouteConflicts returns the approved routes that are not installed because this
// host is itself in such a network.
func (m *Manager) RouteConflicts() []netip.Prefix {
	if c := m.conflicts.Load(); c != nil {
		return slices.Clone(*c)
	}
	return nil
}

// Verify reads everything back and refuses any difference from the view.
func (m *Manager) Verify(ctx context.Context, spec DeviceSpec) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.ownedLocked(&spec); err != nil {
		return err
	}
	if err := m.host.ready(m.id, TunnelMTU); err != nil {
		return fmt.Errorf("%w: adapter settings: %w", ErrVerificationMismatch, err)
	}
	current, err := readDevice(m.wgDev)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerificationMismatch, err)
	}
	if current.PublicKey != wgtypes.Key(spec.PublicKey) || spec.ListenPort > 0 && current.ListenPort != spec.ListenPort {
		return fmt.Errorf("%w: device key or port", ErrVerificationMismatch)
	}
	peers, err := resolveManagedForVerify(m.MuxBind(), spec.Peers)
	if err != nil {
		return err
	}
	if err := verifyWGPeers(current.Peers, peers); err != nil {
		return err
	}
	addrs, err := m.host.addrs(m.id)
	if err != nil || !equalPrefixSets(addrs, spec.SelfAddresses) {
		return fmt.Errorf("%w: adapter addresses", ErrVerificationMismatch)
	}
	hosts, subnets := desiredPeerRoutes(spec.Peers)
	conflicts := m.RouteConflicts()
	subnets = slices.DeleteFunc(subnets, func(p netip.Prefix) bool { return slices.Contains(conflicts, p) })
	routes, err := m.host.routes(m.id)
	if err != nil || !equalPrefixSets(routes, append(hosts, subnets...)) {
		return fmt.Errorf("%w: adapter routes", ErrVerificationMismatch)
	}
	return nil
}

// Isolate stops WireGuard and removes peers, routes and addresses (ADR-055).
func (m *Manager) Isolate(ctx context.Context) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.ownedLocked(nil); err != nil {
		return err
	}
	return m.isolateLocked()
}

func (m *Manager) isolateLocked() error {
	m.hostRoutes, m.subnetRoutes = nil, nil
	m.conflicts.Store(nil)
	var errs []error
	if m.wgDev.Down() != nil {
		errs = append(errs, errDevice)
	}
	errs = append(errs, configureDevice(m.wgDev, wgtypes.Config{ReplacePeers: true}),
		reconcile(m.id, nil, m.host.routes, m.host.addRoute, m.host.delRoute),
		reconcile(m.id, nil, m.host.addrs, m.host.addAddr, m.host.delAddr))
	current, err := readDevice(m.wgDev)
	if err != nil || len(current.Peers) != 0 {
		errs = append(errs, errors.New("peers remain"))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("%w: %w", ErrIsolationFailed, err)
	}
	return nil
}

// Teardown removes the adapter and proves that it is gone (ADR-055, ADR-057).
// The system removes what is left on an adapter together with it, so a failed
// isolation does not keep it alive.
func (m *Manager) Teardown(ctx context.Context) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.ownedLocked(nil); err != nil {
		return err
	}
	_ = m.isolateLocked()
	m.muxBind.Store(nil)
	m.pathState, m.pinned = peerPathState{}, nil
	m.wgDev.Close() // It closes the adapter too.
	if err := m.waitAbsent(ctx, m.AdapterName()); err != nil {
		return fmt.Errorf("%w: %w", ErrIsolationFailed, err)
	}
	m.wgDev, m.id = nil, 0
	m.adapter.Store(nil)
	avoidTunnel(0)
	return nil
}

// PeerHandshakes returns the time of the last handshake of each peer.
func (m *Manager) PeerHandshakes(ctx context.Context) (Handshakes, error) {
	raw, err := m.uapi(ctx)
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	return parseHandshakeUAPI(raw)
}

// Traffic returns the byte counters of each peer.
func (m *Manager) Traffic(ctx context.Context) (map[[KeySize]byte]PeerTraffic, error) {
	raw, err := m.uapi(ctx)
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	return parseTrafficUAPI(raw)
}

func (m *Manager) uapi(ctx context.Context) ([]byte, error) {
	if err := m.lock(ctx); err != nil {
		return nil, err
	}
	defer m.mu.Unlock()
	if err := m.ownedLocked(nil); err != nil {
		return nil, err
	}
	return dumpDevice(m.wgDev)
}
