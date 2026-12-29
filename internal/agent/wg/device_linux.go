//go:build linux

package wg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/agent/filter"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Manager manages a Linux kernel or userspace wireguard-go device, plus its
// netlink addresses and narrow host routes.
type Manager struct {
	mu      operationMutex
	ifname  string
	backend Backend
	port    int
	owned   bool

	nl              *netlinkClient
	wgClient        wgControl
	ctx             context.Context
	op              operation
	pinnedEndpoints map[wgtypes.Key]bool
	pathState       peerPathState

	// Routes of the last Apply. RefreshRoutes checks them again after a network change.
	hostRoutes, subnetRoutes []netip.Prefix
	conflicts                atomic.Pointer[[]netip.Prefix]
	exit                     ExitRouting

	// Userspace wireguard-go ownership (nil for BackendKernel).
	tunDev     tun.Device
	wgDev      *device.Device
	muxBind    atomic.Pointer[MuxBind]
	uapiLn     net.Listener
	uapiDone   chan struct{}
	uapiWG     sync.WaitGroup
	uapiConnMu sync.Mutex
	uapiConns  map[net.Conn]struct{}
}

type wgControl interface {
	Device(string) (*wgtypes.Device, error)
	ConfigureDevice(string, wgtypes.Config) error
	Close() error
}

func (m *Manager) beginLocked(ctx context.Context, recovery bool) error {
	m.ctx = ctx
	if err := ctx.Err(); err != nil {
		return err
	}
	if !recovery && (m.op.uncertain || (m.nl != nil && m.nl.uncertain)) {
		return ErrOutcomeUnknown
	}
	return nil
}

func (m *Manager) wgDeviceLocked() (*wgtypes.Device, error) {
	ctx, cancel := context.WithTimeout(m.ctx, netlinkIOTimeout)
	defer cancel()
	wc, name := m.wgClient, m.ifname
	var dev *wgtypes.Device
	err := m.op.run(ctx, func() error {
		var err error
		dev, err = wc.Device(name)
		if dev != nil {
			// P1-09 readback never needs private material (AB-21).
			clear(dev.PrivateKey[:])
		}
		return safeWGError(err)
	})
	if err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			m.interruptWGLocked()
		}
		return nil, err
	}
	return dev, nil
}

func (m *Manager) wgConfigureLocked(cfg wgtypes.Config) error {
	ctx, cancel := context.WithTimeout(m.ctx, netlinkIOTimeout)
	defer cancel()
	if !m.op.settled() {
		return ErrOutcomeUnknown
	}
	// The worker may outlive cancellation. It owns its key copy so the
	// caller can wipe its stack without racing wgctrl (P1-09, AB-21).
	var key wgtypes.Key
	if cfg.PrivateKey != nil {
		key = *cfg.PrivateKey
		cfg.PrivateKey = &key
	}
	wc, name := m.wgClient, m.ifname
	err := m.op.run(ctx, func() error {
		defer clear(key[:])
		return safeWGError(wc.ConfigureDevice(name, cfg))
	})
	if errors.Is(err, ErrOutcomeUnknown) {
		m.interruptWGLocked()
	} else {
		clear(key[:])
	}
	return err
}

func (m *Manager) interruptWGLocked() {
	// P1-09: close kernel netlink I/O, or the owned userspace connections.
	// Keep the pending worker registered until it actually exits; neither
	// closure nor a timeout proves that a mutation was rolled back.
	if m.backend == BackendKernel && m.wgClient != nil {
		_ = m.wgClient.Close()
	}
	m.uapiConnMu.Lock()
	defer m.uapiConnMu.Unlock()
	for c := range m.uapiConns {
		_ = c.Close()
	}
}

var _ Dataplane = (*Manager)(nil)

// NewManager validates configuration and prepares a Linux dataplane manager.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if err := filter.ValidateInterfaceName(cfg.InterfaceName); err != nil {
		return nil, err
	}
	if cfg.Backend != BackendUserspace && cfg.Backend != BackendKernel {
		return nil, fmt.Errorf("%w: unsupported backend %d", ErrInvalidConfig, cfg.Backend)
	}
	if cfg.ListenPort < 0 || cfg.ListenPort > 65535 {
		return nil, fmt.Errorf("%w: invalid listen port", ErrInvalidConfig)
	}
	return &Manager{
		ifname:  cfg.InterfaceName,
		backend: cfg.Backend,
		port:    cfg.ListenPort,
	}, nil
}

// Close releases internal netlink and wgctrl handles without deleting kernel
// state unless Teardown was called. A still-pending call is interrupted and
// returns ErrOutcomeUnknown; retry Close after the worker exits (P1-09).
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.op.settled() {
		m.interruptWGLocked()
		return ErrOutcomeUnknown
	}
	var errs []error
	if m.wgClient != nil {
		if err := m.wgClient.Close(); err != nil {
			errs = append(errs, err)
		}
		m.wgClient = nil
	}
	if m.nl != nil {
		if err := m.nl.close(); err != nil {
			errs = append(errs, err)
		}
		m.nl = nil
	}
	return errors.Join(errs...)
}

func (m *Manager) ensureNetlinkLocked() error {
	if m.nl == nil {
		nl, err := openNetlinkClient()
		if err != nil {
			return err
		}
		m.nl = nl
	}
	m.nl.ctx = m.ctx
	return nil
}

func (m *Manager) ensureClientsLocked() error {
	if err := m.ensureNetlinkLocked(); err != nil {
		return err
	}
	if m.op.uncertain && m.op.settled() && m.wgClient != nil {
		_ = m.wgClient.Close()
		m.wgClient = nil
	}
	if m.wgClient == nil {
		wc, err := wgctrl.New()
		if err != nil {
			return fmt.Errorf("wgctrl client: %w", err)
		}
		m.wgClient = wc
	}
	return nil
}

// EnsureDevice verifies or creates the owned WireGuard interface before link-up.
func (m *Manager) EnsureDevice(ctx context.Context, allowExistingOwned bool) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, false); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.ensureClientsLocked(); err != nil {
		return err
	}

	info, err := m.nl.getLinkByName(m.ifname)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("query link %s: %w", m.ifname, err)
	}

	if m.backend == BackendKernel {
		if exists {
			if info.Kind != "wireguard" || !allowExistingOwned {
				return fmt.Errorf("%w: link %s already exists (kind=%q)", ErrOwnershipCollision, m.ifname, info.Kind)
			}
			m.owned = true
			return nil
		}
		if err := m.nl.createWireGuardLink(m.ifname, TunnelMTU); err != nil {
			return fmt.Errorf("create kernel wireguard link %s: %w", m.ifname, err)
		}
		m.owned = true
		return nil
	}

	// BackendUserspace: if we already own an active wireguard-go device in this
	// process, keep it.
	if m.wgDev != nil {
		if !exists {
			return fmt.Errorf("%w: userspace interface %s vanished", ErrVerificationMismatch, m.ifname)
		}
		m.owned = true
		return nil
	}
	if exists {
		// On restart, an existing TUN device without a running process cannot be
		// re-adopted; delete only if ownership is explicitly verified and kind=="tun".
		if !allowExistingOwned || (info.Kind != "tun" && info.Kind != "") {
			return fmt.Errorf("%w: link %s already exists (kind=%q)", ErrOwnershipCollision, m.ifname, info.Kind)
		}
		if err := m.isolateLinkLocked(info); err != nil {
			return err
		}
		if err := m.nl.deleteLink(info.Index); err != nil {
			return fmt.Errorf("delete stale owned link %s: %w", m.ifname, err)
		}
		if err := m.waitLinkAbsentLocked(ctx); err != nil {
			return err
		}
	}

	if err := m.startUserspaceDeviceLocked(); err != nil {
		return err
	}
	m.owned = true
	return nil
}

func (m *Manager) requireOwnership() error {
	if !m.owned {
		return fmt.Errorf("%w: manager has not established interface ownership", ErrOwnershipCollision)
	}
	return nil
}

func (m *Manager) startUserspaceDeviceLocked() error {
	tunDev, err := tun.CreateTUN(m.ifname, TunnelMTU)
	if err != nil {
		return fmt.Errorf("create wireguard-go TUN %s: %w", m.ifname, err)
	}
	cleanupTUN := true
	defer func() {
		if cleanupTUN {
			_ = tunDev.Close()
		}
	}()

	uapiFile, err := ipc.UAPIOpen(m.ifname)
	if err != nil {
		return fmt.Errorf("open UAPI socket %s: %w", m.ifname, err)
	}
	uapiLn, err := ipc.UAPIListen(m.ifname, uapiFile)
	if err != nil {
		_ = uapiFile.Close()
		return fmt.Errorf("listen UAPI socket %s: %w", m.ifname, err)
	}

	muxBind := NewMuxBind(conn.NewDefaultBind())
	wgDev := device.NewDevice(tunDev, muxBind, device.NewLogger(device.LogLevelSilent, ""))
	// Disable endpoint roaming on peers created with a configured endpoint so
	// inbound packets on either path cannot overwrite a pinned 1.0 endpoint
	// (ADR-091) or a synthetic 100::/64 path endpoint, preventing packets from
	// bypassing the path controller (ADR-170, P2-05 section 10.1 item 6).
	// Peers without an endpoint keep learning it from authenticated packets.
	wgDev.DisableSomeRoamingForBrokenMobileSemantics()
	done := make(chan struct{})
	m.tunDev = tunDev
	m.wgDev = wgDev
	m.muxBind.Store(muxBind)
	m.uapiLn = uapiLn
	m.uapiDone = done
	m.uapiConnMu.Lock()
	m.uapiConns = make(map[net.Conn]struct{})
	m.uapiConnMu.Unlock()
	cleanupTUN = false

	m.uapiWG.Add(1)
	go func() {
		defer m.uapiWG.Done()
		for {
			c, aErr := uapiLn.Accept()
			if aErr != nil {
				return
			}
			// ADR-141: refuse beyond the cap without blocking the accept loop.
			if !m.admitUAPI(c) {
				continue
			}
			m.uapiWG.Add(1)
			go func(uc net.Conn) {
				defer m.uapiWG.Done()
				defer func() {
					_ = uc.Close()
					m.uapiConnMu.Lock()
					delete(m.uapiConns, uc)
					m.uapiConnMu.Unlock()
				}()
				// P1-09 bounds the server side too: wgctrl userspace Close
				// cannot interrupt a client read, so every accepted exchange
				// must terminate, including during manager shutdown.
				if err := uc.SetDeadline(time.Now().Add(netlinkIOTimeout)); err != nil {
					return
				}
				wgDev.IpcHandle(uc)
			}(c)
		}
	}()

	if _, err := m.wgDeviceLocked(); err != nil {
		m.stopUserspaceDeviceLocked()
		return fmt.Errorf("verify userspace wgctrl access for %s: %w", m.ifname, err)
	}
	return nil
}

// ADR-141 initial value; change only by a later ADR after measurement.
const maxUAPIConnections = 8

// admitUAPI registers c, or closes it when maxUAPIConnections are already open.
func (m *Manager) admitUAPI(c net.Conn) bool {
	m.uapiConnMu.Lock()
	defer m.uapiConnMu.Unlock()
	if len(m.uapiConns) >= maxUAPIConnections {
		_ = c.Close()
		return false
	}
	m.uapiConns[c] = struct{}{}
	return true
}

func (m *Manager) stopUserspaceDeviceLocked() {
	if m.uapiLn != nil {
		_ = m.uapiLn.Close()
		m.uapiLn = nil
	}
	m.interruptWGLocked()
	m.muxBind.Store(nil)
	m.pathState = peerPathState{}
	if m.wgDev != nil {
		m.wgDev.Close()
		m.wgDev = nil
	}
	m.tunDev = nil
	m.uapiWG.Wait()
	if m.uapiDone != nil {
		close(m.uapiDone)
		m.uapiDone = nil
	}
}

// MuxBind returns the shared WireGuard socket multiplexer for the active
// userspace device, or nil when no userspace device runs (P2-01).
func (m *Manager) MuxBind() *MuxBind {
	return m.muxBind.Load()
}

// SupportsPeerPaths reports whether the manager supports path-managed WireGuard peers.
func (m *Manager) SupportsPeerPaths() bool {
	return m != nil && m.backend == BackendUserspace
}

// Apply installs exact WireGuard keys/peers/AllowedIPs via wgctrl and exact
// interface addresses and peer host routes via netlink (ADR-094).
func (m *Manager) Apply(ctx context.Context, spec DeviceSpec) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, false); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.requireOwnership(); err != nil {
		return err
	}
	if err := ValidateDeviceSpec(spec); err != nil {
		return err
	}
	mux := m.MuxBind()
	if err := checkPathManagedSupport(m.backend, mux, spec.Peers); err != nil {
		return err
	}
	if err := m.ensureClientsLocked(); err != nil {
		return err
	}

	info, err := m.nl.getLinkByName(m.ifname)
	if err != nil {
		return fmt.Errorf("apply query link %s: %w", m.ifname, err)
	}

	privBytes, ok := spec.PrivateKey.copyBytes()
	if !ok {
		return fmt.Errorf("%w: missing private key", ErrInvalidConfig)
	}
	privKey, err := wgtypes.NewKey(privBytes[:])
	clear(privBytes[:])
	if err != nil {
		return fmt.Errorf("%w: invalid private key", ErrInvalidConfig)
	}
	defer clear(privKey[:])

	dev, err := m.wgDeviceLocked()
	if err != nil {
		return err
	}
	var extraCfg wgtypes.Config
	if dev.PublicKey != wgtypes.Key(spec.PublicKey) {
		extraCfg.PrivateKey = &privKey
	}
	// U233: port zero requests initial allocation, not a new socket on reapply.
	if (spec.ListenPort > 0 && dev.ListenPort != spec.ListenPort) || dev.ListenPort == 0 {
		extraCfg.ListenPort = &spec.ListenPort
	}
	// Packets to peers must not enter the tunnel again (ADR-216).
	if mark := bypass.Mark; dev.FirewallMark != mark {
		extraCfg.FirewallMark = &mark
	}
	configure := func(cfg wgtypes.Config) error {
		if err := m.wgConfigureLocked(cfg); err != nil {
			return fmt.Errorf("wgctrl configure %s: %w", m.ifname, err)
		}
		return nil
	}
	nextPinned, err := m.pathState.planAndApply(dev.Peers, spec.Peers, m.pinnedEndpoints, mux, extraCfg, configure)
	if err != nil {
		return err
	}
	m.pinnedEndpoints = nextPinned

	if err := m.reconcileAddrsLocked(info.Index, spec.SelfAddresses); err != nil {
		return err
	}
	if err := m.nl.setLinkState(info.Index, true, uint32(spec.MTU)); err != nil { // #nosec G115 -- MTU validated == 1280
		return fmt.Errorf("set link %s up: %w", m.ifname, err)
	}
	m.hostRoutes, m.subnetRoutes = desiredPeerRoutes(spec.Peers)
	if err := m.reconcileRoutesLocked(info.Index); err != nil {
		return err
	}
	return m.reconcilePolicyLocked(info.Index)
}

// RefreshRoutes compares the installed subnet and LAN routes with the networks
// that the host is in now (ADR-214 point 2).
func (m *Manager) RefreshRoutes(ctx context.Context) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if len(m.subnetRoutes) == 0 && !m.exit.Selected {
		return nil
	}
	if err := m.beginLocked(ctx, false); err != nil {
		return err
	}
	if err := m.ensureNetlinkLocked(); err != nil {
		return err
	}
	ifindex, err := m.activeLinkLocked()
	if err != nil {
		return fmt.Errorf("query link %s: %w", m.ifname, err)
	}
	if ifindex > 0 {
		if err := m.reconcileRoutesLocked(ifindex); err != nil {
			return err
		}
	}
	return m.reconcilePolicyLocked(ifindex)
}

// RouteConflicts returns the approved routes that are not installed because this
// host is itself in such a network.
func (m *Manager) RouteConflicts() []netip.Prefix {
	if c := m.conflicts.Load(); c != nil {
		return slices.Clone(*c)
	}
	return nil
}

// Verify reads back kernel/wgctrl device state, addresses, MTU, link flags,
// and routes, rejecting any divergence from spec.
func (m *Manager) Verify(ctx context.Context, spec DeviceSpec) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, false); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.requireOwnership(); err != nil {
		return err
	}
	if err := ValidateDeviceSpec(spec); err != nil {
		return err
	}
	mux := m.MuxBind()
	if err := checkPathManagedSupport(m.backend, mux, spec.Peers); err != nil {
		return err
	}
	if err := m.ensureClientsLocked(); err != nil {
		return err
	}

	info, err := m.nl.getLinkByName(m.ifname)
	if err != nil {
		return fmt.Errorf("%w: query link %s: %w", ErrVerificationMismatch, m.ifname, err)
	}
	if info.Flags&unix.IFF_UP == 0 || info.MTU != uint32(spec.MTU) { // #nosec G115 -- MTU == 1280
		return fmt.Errorf("%w: link %s flags/mtu mismatch (flags=%#x mtu=%d)", ErrVerificationMismatch, m.ifname, info.Flags, info.MTU)
	}

	dev, err := m.wgDeviceLocked()
	if err != nil {
		return fmt.Errorf("%w: wgctrl readback %s: %w", ErrVerificationMismatch, m.ifname, err)
	}
	if dev.PublicKey != wgtypes.Key(spec.PublicKey) {
		return fmt.Errorf("%w: device public key mismatch", ErrVerificationMismatch)
	}
	if spec.ListenPort > 0 && dev.ListenPort != spec.ListenPort {
		return fmt.Errorf("%w: listen port mismatch", ErrVerificationMismatch)
	}
	if dev.FirewallMark != bypass.Mark {
		return fmt.Errorf("%w: socket mark mismatch", ErrVerificationMismatch)
	}
	resolvedPeers, err := resolveManagedForVerify(mux, spec.Peers)
	if err != nil {
		return err
	}
	if err := verifyWGPeers(dev.Peers, resolvedPeers); err != nil {
		return err
	}

	actualAddrs, err := m.nl.listAddrs(info.Index)
	if err != nil {
		return fmt.Errorf("%w: list addresses: %w", ErrVerificationMismatch, err)
	}
	if !equalPrefixSets(actualAddrs, spec.SelfAddresses) {
		return fmt.Errorf("%w: interface addresses diverge from view", ErrVerificationMismatch)
	}

	actualRoutes, err := m.nl.listRoutes(info.Index)
	if err != nil {
		return fmt.Errorf("%w: list routes: %w", ErrVerificationMismatch, err)
	}
	hosts, subnets := desiredPeerRoutes(spec.Peers)
	conflicts := m.RouteConflicts()
	subnets = slices.DeleteFunc(subnets, func(p netip.Prefix) bool { return slices.Contains(conflicts, p) })
	if !equalPrefixSets(destinations(actualRoutes), append(hosts, subnets...)) ||
		slices.ContainsFunc(actualRoutes, func(r route) bool { return r.table != overlayTable }) {
		return fmt.Errorf("%w: owned routes diverge from narrow peer AllowedIPs", ErrVerificationMismatch)
	}
	return m.verifyPolicyLocked(info.Index)
}

// Isolate brings the owned link down, clears WireGuard peers, and removes
// owned routes and addresses (ADR-055 detach on filter failure).
func (m *Manager) Isolate(ctx context.Context) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, true); err != nil {
		return err
	}
	if err := m.requireOwnership(); err != nil {
		return err
	}

	if err := m.ensureClientsLocked(); err != nil {
		return fmt.Errorf("%w: %w", ErrIsolationFailed, err)
	}
	info, err := m.nl.getLinkByName(m.ifname)
	if errors.Is(err, os.ErrNotExist) {
		if !m.op.settled() {
			return ErrOutcomeUnknown
		}
		m.op.uncertain = false
		m.nl.uncertain = false
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: query link: %w", ErrIsolationFailed, err)
	}
	if err := m.isolateLinkLocked(info); err != nil {
		return err
	}
	m.op.uncertain = false
	m.nl.uncertain = false
	return nil
}

// Teardown isolates the owned interface and deletes the owned link, proving
// the link and routes are absent before returning (ADR-055/057).
func (m *Manager) Teardown(ctx context.Context) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, true); err != nil {
		return err
	}
	if err := m.requireOwnership(); err != nil {
		return err
	}

	if err := m.ensureClientsLocked(); err != nil {
		return err
	}
	info, err := m.nl.getLinkByName(m.ifname)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if isoErr := m.isolateLinkLocked(info); isoErr != nil {
			return isoErr
		}
	}

	if m.backend == BackendUserspace {
		m.stopUserspaceDeviceLocked()
		// If link persisted (e.g., stale TUN), explicitly delete via netlink.
		if info2, qErr := m.nl.getLinkByName(m.ifname); qErr == nil {
			if dErr := m.nl.deleteLink(info2.Index); dErr != nil {
				return fmt.Errorf("delete userspace link %s: %w", m.ifname, dErr)
			}
		}
	} else if err == nil {
		if dErr := m.nl.deleteLink(info.Index); dErr != nil {
			return fmt.Errorf("delete kernel link %s: %w", m.ifname, dErr)
		}
	}
	if err := m.waitLinkAbsentLocked(ctx); err != nil {
		return err
	}
	m.owned = false
	m.op.uncertain = false
	m.nl.uncertain = false
	return nil
}

func (m *Manager) isolateLinkLocked(info linkInfo) error {
	m.hostRoutes, m.subnetRoutes = nil, nil
	m.conflicts.Store(nil)
	var errs []error
	if err := m.nl.setLinkState(info.Index, false, 0); err != nil {
		errs = append(errs, fmt.Errorf("link down: %w", err))
	}
	if m.wgClient != nil {
		if err := m.wgConfigureLocked(wgtypes.Config{ReplacePeers: true}); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("clear peers: %w", err))
		}
	}
	if routes, rErr := m.nl.listRoutes(info.Index); rErr != nil {
		errs = append(errs, fmt.Errorf("list routes: %w", rErr))
	} else {
		for _, rt := range routes {
			if dErr := m.nl.delRoute(rt); dErr != nil {
				errs = append(errs, fmt.Errorf("delete route %v: %w", rt.dst, dErr))
			}
		}
	}
	if addrs, aErr := m.nl.listAddrs(info.Index); aErr != nil {
		errs = append(errs, fmt.Errorf("list addrs: %w", aErr))
	} else {
		for _, addr := range addrs {
			if dErr := m.nl.delAddr(info.Index, addr); dErr != nil {
				errs = append(errs, fmt.Errorf("delete addr %v: %w", addr, dErr))
			}
		}
	}

	// The routing of a selected exit stays and blocks (ADR-216).
	if err := m.reconcilePolicyLocked(0); err != nil {
		errs = append(errs, err)
	}

	// Verify isolation took effect.
	checkInfo, qErr := m.nl.getLinkByName(m.ifname)
	if qErr != nil && !errors.Is(qErr, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("verify link isolation: %w", qErr))
	} else if qErr == nil {
		if checkInfo.Flags&unix.IFF_UP != 0 {
			errs = append(errs, errors.New("interface remained UP after isolation"))
		}
		if routes, rErr := m.nl.listRoutes(checkInfo.Index); rErr != nil || len(routes) != 0 {
			errs = append(errs, errors.New("owned routes remained after isolation"))
		}
		if dev, wErr := m.wgDeviceLocked(); wErr != nil && !errors.Is(wErr, os.ErrNotExist) {
			errs = append(errs, errors.New("wireguard isolation readback failed"))
		} else if wErr == nil && len(dev.Peers) != 0 {
			errs = append(errs, errors.New("wireguard peers remained after isolation"))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrIsolationFailed, errors.Join(errs...))
	}
	return nil
}

func (m *Manager) waitLinkAbsentLocked(ctx context.Context) error {
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, err := m.nl.getLinkByName(m.ifname)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: interface %s still present after teardown", ErrIsolationFailed, m.ifname)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (m *Manager) reconcileAddrsLocked(ifindex int32, desired []netip.Prefix) error {
	current, err := m.nl.listAddrs(ifindex)
	if err != nil {
		return fmt.Errorf("list addresses: %w", err)
	}
	desiredSet := prefixSet(desired)
	currentSet := prefixSet(current)
	for _, p := range current {
		if _, keep := desiredSet[p]; !keep {
			if err := m.nl.delAddr(ifindex, p); err != nil {
				return fmt.Errorf("delete stale address %v: %w", p, err)
			}
		}
	}
	for _, p := range desired {
		if _, ok := currentSet[p]; !ok {
			if err := m.nl.addAddr(ifindex, p); err != nil {
				return fmt.Errorf("add address %v: %w", p, err)
			}
		}
	}
	return nil
}

func (m *Manager) reconcileRoutesLocked(ifindex int32) error {
	current, err := m.nl.listRoutes(ifindex)
	if err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	subnets, conflicts := m.subnetRoutes, []netip.Prefix(nil)
	if len(subnets) != 0 {
		local, err := m.nl.listOtherAddrs(ifindex)
		if err != nil {
			return fmt.Errorf("list host networks: %w", err)
		}
		all, err := m.nl.dumpRoutes()
		if err != nil {
			return fmt.Errorf("list host routes: %w", err)
		}
		// The overlay table comes before the main table, so a route of the host to
		// the same network or to a part of it must be respected here.
		for _, r := range all {
			if r.table == unix.RT_TABLE_MAIN && r.oif != ifindex && r.dst.Bits() > 0 &&
				slices.ContainsFunc(subnets, func(s netip.Prefix) bool { return s.Bits() <= r.dst.Bits() && s.Contains(r.dst.Addr()) }) {
				local = append(local, r.dst)
			}
		}
		subnets, conflicts = splitLocalConflicts(subnets, local)
	}
	desiredSet := prefixSet(slices.Concat(m.hostRoutes, subnets))
	installed := make(map[netip.Prefix]bool)
	for _, r := range current {
		if _, keep := desiredSet[r.dst]; keep && r.table == overlayTable {
			installed[r.dst] = true
		} else if err := m.nl.delRoute(r); err != nil {
			return fmt.Errorf("delete stale route %v: %w", r.dst, err)
		}
	}
	for p := range desiredSet {
		if !installed[p] {
			if err := m.nl.addRoute(ifindex, p); err != nil {
				return fmt.Errorf("add route %v: %w", p, err)
			}
		}
	}
	m.conflicts.Store(&conflicts)
	return nil
}

func destinations(routes []route) []netip.Prefix {
	out := make([]netip.Prefix, len(routes))
	for i, r := range routes {
		out[i] = r.dst
	}
	return out
}

func desiredPeerRoutes(peers []admission.WireGuardPeer) (hosts, subnets []netip.Prefix) {
	for _, p := range peers {
		hosts = append(hosts, p.AllowedIPs...)
		subnets = append(subnets, p.Routes...)
	}
	return hosts, subnets
}

func prefixesToIPNets(prefixes []netip.Prefix) []net.IPNet {
	out := make([]net.IPNet, 0, len(prefixes))
	for _, p := range prefixes {
		addr := p.Addr()
		bits := addr.BitLen()
		mask := net.CIDRMask(p.Bits(), bits)
		out = append(out, net.IPNet{
			IP:   net.IP(addr.AsSlice()),
			Mask: mask,
		})
	}
	return out
}

func ipNetsToPrefixes(nets []net.IPNet) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(nets))
	for _, n := range nets {
		addr, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			return nil, fmt.Errorf("%w: invalid IPNet in wgctrl readback", ErrVerificationMismatch)
		}
		addr = addr.Unmap()
		ones, bits := n.Mask.Size()
		p := netip.PrefixFrom(addr, ones)
		if bits != addr.BitLen() || p != p.Masked() {
			return nil, fmt.Errorf("%w: invalid AllowedIPs in wgctrl readback", ErrVerificationMismatch)
		}
		out = append(out, p)
	}
	return out, nil
}

func verifyWGPeers(actual []wgtypes.Peer, expected []admission.WireGuardPeer) error {
	if len(actual) != len(expected) {
		return fmt.Errorf("%w: peer count mismatch (got %d, want %d)", ErrVerificationMismatch, len(actual), len(expected))
	}
	byKey := make(map[wgtypes.Key]wgtypes.Peer, len(actual))
	for _, p := range actual {
		byKey[p.PublicKey] = p
	}
	for _, want := range expected {
		got, ok := byKey[wgtypes.Key(want.PublicKey)]
		if !ok {
			return fmt.Errorf("%w: missing configured peer in wgctrl readback", ErrVerificationMismatch)
		}
		gotPrefixes, err := ipNetsToPrefixes(got.AllowedIPs)
		if err != nil {
			return err
		}
		if !equalPrefixSets(gotPrefixes, want.Prefixes()) {
			return fmt.Errorf("%w: peer AllowedIPs mismatch in wgctrl readback", ErrVerificationMismatch)
		}
		if want.Endpoint != nil {
			if got.Endpoint == nil {
				return fmt.Errorf("%w: peer endpoint missing in wgctrl readback", ErrVerificationMismatch)
			}
			gotAddr, ok := netip.AddrFromSlice(got.Endpoint.IP)
			if !ok || got.Endpoint.Zone != "" || got.Endpoint.Port < 0 || got.Endpoint.Port > 65535 ||
				netip.AddrPortFrom(gotAddr.Unmap(), uint16(got.Endpoint.Port)) != *want.Endpoint { // #nosec G115 -- port range checked
				return fmt.Errorf("%w: peer endpoint mismatch in wgctrl readback", ErrVerificationMismatch)
			}
		}
	}
	return nil
}

func prefixSet(in []netip.Prefix) map[netip.Prefix]struct{} {
	m := make(map[netip.Prefix]struct{}, len(in))
	for _, p := range in {
		m[netip.PrefixFrom(p.Addr().Unmap(), p.Bits())] = struct{}{}
	}
	return m
}

func equalPrefixSets(a, b []netip.Prefix) bool {
	sa := sortedUniquePrefixes(a)
	sb := sortedUniquePrefixes(b)
	return slices.Equal(sa, sb)
}

func sortedUniquePrefixes(in []netip.Prefix) []netip.Prefix {
	m := prefixSet(in)
	out := make([]netip.Prefix, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	slices.SortFunc(out, func(x, y netip.Prefix) int {
		if c := x.Addr().Compare(y.Addr()); c != 0 {
			return c
		}
		return x.Bits() - y.Bits()
	})
	return out
}
