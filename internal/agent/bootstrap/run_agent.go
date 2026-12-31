//go:build linux || windows || darwin

package bootstrap

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/discovery"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/hostdns"
	"github.com/zed378/zedhub/internal/agent/hostlinux"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/identityreset"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// hostDataplane retains close and diagnostic seams without exposing backend
// internals or erasing the filter's ADR-106 optional close-only method.
type hostDataplane interface {
	wg.Dataplane
	adapters.HandshakeSource
	Close() error
}

func platformRun(ctx context.Context, opts Options) error {
	events := NewEventLogger(opts.Stderr)
	opts.Stderr = events
	return run(ctx, opts, dependencies{
		load: func(path string) (*config.Config, error) {
			cfg, err := config.Load(path)
			events.Startup("config", err)
			return cfg, err
		},
		acquire: func(dir string) (ownership, error) {
			lock, err := agentlock.Acquire(dir)
			events.Startup("ownership", err)
			return lock, err
		},
		compose: func(ctx context.Context, cfg *config.Config, opts Options) (process, error) {
			p, err := compose(ctx, cfg, opts)
			events.Startup("composition", err)
			return p, err
		},
	})
}

type agentProcess struct {
	supervisor *daemon.Supervisor
	socket     *localapi.Server
	managed    *agentruntime.Managed
	slot       *sessionSlot
	dataplane  hostDataplane
	runFailed  bool
	events     *EventLogger
	rekey      *rekey
}

func (p *agentProcess) RestartWanted() bool { return p.rekey != nil && p.rekey.RestartWanted() }

func (p *agentProcess) Run(ctx context.Context) error {
	err := p.rekey.run(ctx, p.supervisor.Run)
	p.events.Startup("supervisor", err)
	p.runFailed = errors.Is(err, daemon.ErrSupervisorShutdown)
	return err
}
func (p *agentProcess) Close(ctx context.Context) (result error) {
	defer func() { p.events.Startup("shutdown", result) }()
	if p.runFailed {
		return ErrShutdown
	}
	if p.managed != nil && p.managed.Down(ctx) != nil {
		return ErrShutdown
	}
	if p.slot != nil {
		if s := p.slot.get(); s != nil {
			s.views.Detach()
			if (installerSlot{p.slot}).Down(ctx) != nil {
				return ErrShutdown
			}
		}
	}
	if p.dataplane != nil && p.dataplane.Close() != nil {
		return ErrShutdown
	}
	if p.socket != nil && p.socket.Close() != nil {
		return ErrShutdown
	}
	return nil
}

func startExits(ctx context.Context, cfg *config.Config, names *hostdns.Manager, events *EventLogger) (*state.FileStore, hostlinux.Dataplane, *exitService, error) {
	store, err := state.OpenFileStore(cfg.StateDir)
	if err != nil {
		return nil, nil, nil, err
	}
	dp, err := hostlinux.NewDataplane(*cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	exits := newExitService(cfg, dp, store, names.Upstreams, events)
	return store, dp, exits, exits.start(ctx)
}

// compose runs only while agent.lock is held. For an enrolled node closed
// recovery precedes Listen; enrollment creates no host attachment (ADR-108).
func compose(ctx context.Context, cfg *config.Config, opts Options) (process, error) {
	events := NewEventLogger(opts.Stderr)
	p := &agentProcess{events: events}
	restoreHostDNS(ctx, cfg, events)
	// The choice of an exit comes before everything that can fail, so that its
	// traffic is blocked also if the agent does not start (ADR-216).
	hostNames := hostdns.New(hostdns.Options{StateDir: cfg.StateDir, Mode: hostdns.Mode(cfg.DNSMode)})
	store, dp, exits, exitErr := startExits(ctx, cfg, hostNames, events)
	if dp != nil {
		p.dataplane = dp
	}
	// ADR-162: a half-finished reset must not become a mixed or new identity.
	if pending, err := identityreset.Pending(cfg.StateDir); err != nil {
		return p, ErrStartup
	} else if pending {
		return p, ErrResetIncomplete
	}
	if exitErr != nil {
		return p, ErrStartup
	}
	ids, err := identity.OpenFileStore(cfg.StateDir)
	if err != nil {
		return p, ErrStartup
	}
	rec, err := ids.Load(ctx, cfg.ControllerID)
	if err != nil && !errors.Is(err, identity.ErrMissing) {
		return p, ErrStartup
	}
	enrolled := err == nil
	if enrolled {
		if rec == nil {
			return p, ErrStartup
		}
		if _, err := enrollflow.ResolveControllerURL(cfg.ControllerURL, rec.ControllerURL, ""); err != nil {
			return p, ErrStartup
		}
	}
	if err := checkExistingKeyCustody(cfg.StateDir); err != nil {
		return p, err
	}
	keyIdentity, err := keys.LoadOrCreate(cfg.StateDir)
	if err != nil {
		return p, ErrStartup
	}
	events.Startup("identity", nil)
	roots, err := cfg.RootCAs()
	if err != nil {
		return p, ErrStartup
	}
	relayRoots, err := cfg.RelayRootCAs()
	if err != nil {
		return p, ErrStartup
	}
	proxy, err := cfg.LoadProxy()
	if err != nil {
		return p, ErrStartup
	}
	p.rekey = &rekey{stateDir: cfg.StateDir, current: keyIdentity, events: events}
	preparer, err := enrollflow.New(enrollflow.Config{ControllerURL: cfg.ControllerURL, ControllerID: cfg.ControllerID, RootCAs: roots, Proxy: proxy, Identity: keyIdentity, IdentityStore: ids, ProtectedRecord: store, Stager: p.rekey})
	if err != nil {
		return p, ErrStartup
	}
	p.rekey.preparer = preparer
	nft, err := hostlinux.NewFilter(*cfg, dp)
	if err != nil {
		return p, ErrStartup
	}
	events.Startup("dataplane", nil)
	slot := &sessionSlot{events: events}
	p.slot = slot
	var managed *agentruntime.Managed
	bind := func(ctx context.Context) error {
		r, err := ids.Load(ctx, cfg.ControllerID)
		if err != nil {
			return ErrStartup
		}
		if old := slot.get(); old != nil {
			if old.record.NodeID != r.NodeID || old.record.NetworkID != r.NetworkID {
				return ErrStartup
			}
			return nil
		}
		origin, err := enrollflow.ResolveControllerURL(cfg.ControllerURL, r.ControllerURL, "")
		if err != nil {
			return ErrStartup
		}
		boundConfig := *cfg
		boundConfig.ControllerURL = origin
		s, err := newSession(ctx, &boundConfig, *r, keyIdentity, store, nft, dp, exits, p.rekey.observed, control.ClientConfig{ControllerURL: origin, RootCAs: roots, Proxy: proxy, StateObserver: events.Control, AttemptObserver: attemptLogger(events),
			// Nodes enrolled before P2-02 register their disco key here (ADR-173).
			Disco: &control.DiscoConfig{PublicKey: keyIdentity.PublicKeys().Disco}}, relayRoots, events)
		if err != nil {
			return err
		}
		slot.set(s)
		return nil
	}
	if enrolled {
		if rec == nil {
			return p, ErrStartup
		}
		// A bad record must not stop here: the installer refuses it too, and it
		// closes a gate that an earlier run left behind (ADR-057).
		if err := adoptNodeKey(store, *rec, keyIdentity.PublicKeys(), cfg.ControllerURL); err != nil {
			events.Startup("rekey", err)
		}
		if err := bind(ctx); err != nil {
			return p, err
		}
		s := slot.get()
		s.tornDown = false
		if err := s.installer.Start(ctx, keyIdentity.PublicKeys().Machine); err != nil {
			events.Startup("recovery", err)
			events.Gate(s.installer.Status(), "recovery")
			return p, ErrStartup
		}
		events.Startup("recovery", nil)
		events.Gate(s.installer.Status(), "recovery")
		if err := s.receiver.SeedRevisionFloor(s.installer.Status().RevisionFloor); err != nil {
			return p, ErrStartup
		}
		s.recovered = true
	}
	r, err := agentruntime.New(agentruntime.Config{Keys: machineKeys{keyIdentity}, Installer: installerSlot{slot}, Control: controlSlot{slot}, Netmaps: netmapSlot{slot}, LeaseCheckInterval: time.Second, ShutdownTimeout: 10 * time.Second, CancelProbes: slot.cancelProbes, ExitObserver: events.RuntimeExit})
	if err != nil {
		return p, ErrStartup
	}
	managed, err = agentruntime.NewManaged(context.WithoutCancel(ctx), r, prepareAndBind{preparer: preparer, bind: bind, events: events})
	if err != nil {
		return p, ErrStartup
	}
	p.managed = managed
	diagnostics := &localViews{rekey: p.rekey, slot: slot, managed: managed, dataplane: dp, exits: exits, metrics: events.metrics}
	probe, err := ping.NewAdapter(context.WithoutCancel(ctx), adapterName(dp, cfg.InterfaceName), diagnostics)
	if err != nil {
		return p, ErrStartup
	}
	// The handler resolves the supervisor only after Listen; construction itself
	// must not admit mutations or start a worker (ADR-109, U149).
	handler := &daemon.ForwardingHandler{}
	socket, err := localapi.NewServer(localapi.Config{Path: opts.SocketPath, OperatorGroup: cfg.OperatorGroup, Logger: events.logger}, handler)
	if err != nil {
		return p, ErrStartup
	}
	p.socket = socket
	p.supervisor, err = daemon.NewSupervisor(daemon.SupervisorConfig{Runtime: managed, Socket: socket, Handler: handler, Reauth: p.rekey.Reauth, Enrolled: enrolled, ShutdownTimeout: 10 * time.Second, StartupTimeout: 60 * time.Second})
	if err != nil {
		return p, ErrStartup
	}
	if err := handler.Bind(p.supervisor, lifecycle.Dependencies{Status: diagnostics, Peers: diagnostics, Pinger: probe, Netchecker: diagnostics, Metrics: diagnostics, Exits: exits, Version: opts.Version}); err != nil {
		return p, ErrStartup
	}
	return p, nil
}

// adoptNodeKey follows a key change that ended before the protected record
// named the new key (ADR-208).
func adoptNodeKey(store *state.FileStore, rec identity.Record, pub keys.PublicKeys, configured string) error {
	origin, err := enrollflow.ResolveControllerURL(configured, rec.ControllerURL, "")
	if err != nil {
		return err
	}
	if origin, err = state.NormalizeOrigin(origin); err != nil {
		return err
	}
	return store.AdoptNodeKey(state.ExpectedBinding{
		NetworkID: rec.NetworkID, RecipientNodeID: rec.NodeID,
		MachinePublicKey: pub.Machine, NodePublicKey: pub.Node, ControllerOrigin: origin,
	})
}

func checkExistingKeyCustody(dir string) error {
	// ADR-038/105/108: pending or protected state also means that missing keys
	// cannot be regenerated as a fresh identity after a crash.
	existing := false
	for _, name := range []string{identity.FileName, identity.PendingFileName, "install.state"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			existing = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return ErrStartup
		}
	}
	if existing {
		for _, name := range []string{"machine.key", "node.key", "disco.key"} {
			if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
				return ErrStartup
			}
		}
	}
	return nil
}

type prepareAndBind struct {
	preparer agentruntime.UpPreparer
	bind     func(context.Context) error
	events   *EventLogger
}

// AbandonPending changes only pending enrollment state; it must not bind or
// replace a running overlay (ADR-117). Managed owns operation serialization.
func (p prepareAndBind) AbandonPending(ctx context.Context) error {
	abandoner, ok := p.preparer.(agentruntime.PendingAbandoner)
	if !ok {
		return agentruntime.ErrAbandonPending
	}
	return abandoner.AbandonPending(ctx)
}

func (p prepareAndBind) PrepareUp(ctx context.Context, url, network string, key []byte) error {
	defer clear(key)
	if err := p.preparer.PrepareUp(ctx, url, network, key); err != nil {
		var pending *agentruntime.PendingError
		if !errors.As(err, &pending) {
			p.events.Enrollment(err)
		}
		return err
	}
	err := p.bind(ctx)
	p.events.Enrollment(err)
	return err
}

func (p prepareAndBind) PrepareLogin(ctx context.Context, url, network string, newCode bool) error {
	login, ok := p.preparer.(agentruntime.LoginPreparer)
	if !ok {
		return agentruntime.ErrPrepareUp
	}
	if err := login.PrepareLogin(ctx, url, network, newCode); err != nil {
		var pending *agentruntime.PendingError
		if !errors.As(err, &pending) {
			p.events.Enrollment(err)
		}
		return err
	}
	err := p.bind(ctx)
	p.events.Enrollment(err)
	return err
}

type machineKeys struct{ identity *keys.Identity }

func (k machineKeys) LoadMachinePublicKey(ctx context.Context) ([32]byte, error) {
	if err := ctx.Err(); err != nil {
		return [32]byte{}, err
	}
	return k.identity.PublicKeys().Machine, nil
}

type session struct {
	record    identity.Record
	installer *install.Installer
	receiver  *agentnetmap.Receiver
	control   *control.Client
	views     *adapters.Views
	discovery *discovery.Service
	ports     *portMapping
	disco     *discoService
	paths     *pathService
	roaming   *roaming
	dns       *dnsService
	subnets   *subnetService
	exits     *exitService
	recovered bool
	tornDown  bool
}
type sessionSlot struct {
	mu      sync.RWMutex
	current *session
	events  *EventLogger
}

func (s *sessionSlot) get() *session  { s.mu.RLock(); defer s.mu.RUnlock(); return s.current }
func (s *sessionSlot) set(v *session) { s.mu.Lock(); defer s.mu.Unlock(); s.current = v }
func (s *sessionSlot) cancelProbes() {
	if v := s.get(); v != nil {
		v.views.Detach()
	}
}

func newSession(ctx context.Context, cfg *config.Config, rec identity.Record, key *keys.Identity, store state.Store, nft filter.Manager, dp wg.Dataplane, exits *exitService, onOtherSelfKey func([32]byte), transport control.ClientConfig, relayRoots *x509.CertPool, events *EventLogger) (*session, error) {
	local := admission.LocalIdentity{NetworkID: rec.NetworkID, NodeID: rec.NodeID, NodePublicKey: key.PublicKeys().Node, AdvertisedRoutes: cfg.AdvertiseRoutes}
	private, err := key.WireGuardPrivateKey()
	if err != nil {
		return nil, ErrStartup
	}
	installer, err := install.NewInstaller(install.Config{Local: local, NodePrivateKey: private, ControllerOrigin: cfg.ControllerURL, ListenPort: int(cfg.ListenPort), Enrolled: true, Filter: nft, Dataplane: dp, StateStore: store, LocalExit: exits.localExit})
	if err != nil {
		return nil, ErrStartup
	}
	views, err := adapters.NewViews(context.WithoutCancel(ctx))
	if err != nil {
		return nil, ErrStartup
	}
	overlay, maps := &overlayAddrs{}, &lateRelayMaps{}
	hints := &lateHints{}
	prober, err := newDisco(rec.NetworkID, rec.NodeID, dp, key, hints, events)
	if err != nil {
		return nil, ErrStartup
	}
	paths, err := newPaths(pathDeps{networkID: rec.NetworkID, nodeID: rec.NodeID, dataplane: dp, relayMaps: maps, relayRoots: relayRoots, proxy: transport.Proxy, signer: key, disco: prober.manager, events: events})
	if err != nil {
		return nil, ErrStartup
	}
	ifname := adapterName(dp, cfg.InterfaceName)
	finder := newDiscovery(dp, ifname, maps, overlay, paths.selector.NotifySTUNRound)
	paths.discovery = finder
	ports := newPortMapping(cfg, dp, finder, paths.overlayPrefixes, events.PortMapping)
	names, err := newDNSService(cfg, ifname, events)
	if err != nil {
		return nil, err
	}
	applier := observedApplier{ViewApplier: installedApplier{installer: installer, views: views, machine: key.PublicKeys().Machine, local: local, managed: paths.prepare}, status: installer.Status, events: events}
	receiver, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{NetworkID: rec.NetworkID, NodeID: rec.NodeID, SelfNodePubKey: local.NodePublicKey, Applier: dnsApplier{dns: names, exits: exits, ViewApplier: discoveryApplier{ViewApplier: pathApplier{ViewApplier: discoApplier{ViewApplier: applier, disco: prober}, paths: paths}, overlay: overlay, notifier: viewNotifiers{finder, ports}}}, OnOtherSelfKey: onOtherSelfKey, OnLeaseExpired: func() {
		views.Detach()
		names.clearNames()
		exits.clearView()
		paths.clear()
		prober.clearPeers()
	}})
	if err != nil {
		return nil, ErrStartup
	}
	maps.receiver = receiver
	exits.bind(exitSession{reinstall: receiver.Reinstall, setResolvers: names.setExit, replaced: names.previousResolvers})
	auth, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{Identity: key, ControllerID: cfg.ControllerID, NetworkID: rec.NetworkID, NodeID: rec.NodeID})
	if err != nil {
		return nil, ErrStartup
	}
	transport.Authenticator = auth
	transport.NetmapHandler = receiver
	if transport.Disco != nil {
		bound := *transport.Disco
		bound.OnHint, bound.OnKeyAnswer = prober.hint, prober.keyAnswer
		transport.Disco = &bound
	}
	transport.Paths = &control.PathsConfig{OnStream: paths.onStream}
	subnets := newSubnetService(cfg.AdvertiseRoutes, dp, events)
	transport.Routes = subnets.controlConfig()
	transport.Exit = &exits.offer
	client, err := control.NewClient(transport)
	if err != nil {
		return nil, ErrStartup
	}
	hints.client.Store(client)
	paths.client.Store(client)
	roam := newRoaming(ifname, events,
		[]func(){finder.NetworkChanged, ports.networkChanged, paths.prober.NetworkChanged, names.networkChanged, exits.networkChanged, subnets.networkChanged},
		[]func(affectedFunc){paths.manager.NetworkChanged, client.NetworkChanged})
	return &session{record: rec, installer: installer, receiver: receiver, control: client, views: views, discovery: finder, ports: ports, disco: prober, paths: paths, roaming: roam, dns: names, subnets: subnets, exits: exits, tornDown: true}, nil
}

type installerSlot struct{ *sessionSlot }

func (s installerSlot) Start(ctx context.Context, key [32]byte) error {
	v := s.get()
	if v == nil {
		return ErrStartup
	}
	v.tornDown = false
	if v.recovered {
		v.recovered = false
		return nil
	}
	if err := v.installer.Start(ctx, key); err != nil {
		s.events.Gate(v.installer.Status(), "startup")
		return err
	}
	s.events.Gate(v.installer.Status(), "startup")
	// U163 also consumes this seam; bootstrap must never start a control worker
	// before the receiver enforces the protected floor (ADR-089, AB-13).
	return v.receiver.SeedRevisionFloor(v.installer.Status().RevisionFloor)
}
func (s installerSlot) CheckLease(ctx context.Context) (bool, error) {
	v := s.get()
	if v == nil {
		return false, ErrStartup
	}
	ok, err := v.installer.CheckLease(ctx)
	if err != nil {
		s.events.Apply(err)
		s.events.Gate(v.installer.Status(), "lease_check_failed")
	} else if !ok {
		s.events.Gate(v.installer.Status(), "lease_expired")
	}
	if !ok || err != nil {
		v.views.Detach()
		v.dns.clearNames()
		v.exits.clearView()
	}
	return ok, err
}
func (s installerSlot) Down(ctx context.Context) error {
	v := s.get()
	if v == nil {
		return nil
	}
	v.views.Detach()
	if v.tornDown {
		return nil
	}
	if err := v.installer.Down(ctx); err != nil {
		s.events.Apply(err)
		s.events.Gate(v.installer.Status(), "down")
		return err
	}
	s.events.Gate(v.installer.Status(), "down")
	v.tornDown = true
	return nil
}

// CloseGateOnExpiry lets the runtime close the gate before either shutdown
// wait starts (ADR-145). A torn-down or absent installer has no gate to close.
func (s installerSlot) CloseGateOnExpiry(ctx context.Context) error {
	v := s.get()
	if v == nil || v.tornDown {
		return nil
	}
	if err := v.installer.CloseGateOnExpiry(ctx); err != nil {
		s.events.Apply(err)
		s.events.Gate(v.installer.Status(), "down")
		return err
	}
	s.events.Gate(v.installer.Status(), "down")
	return nil
}

func (s installerSlot) Status() install.Status {
	if v := s.get(); v != nil {
		return v.installer.Status()
	}
	return install.Status{}
}

type controlSlot struct{ *sessionSlot }

func (s controlSlot) Run(ctx context.Context) error {
	v := s.get()
	if v == nil {
		return ErrStartup
	}
	return runWithDiscovery(ctx, v.discovery.Run, func(ctx context.Context) error {
		return runWithDiscovery(ctx, v.disco.Run, func(ctx context.Context) error {
			return runWithDiscovery(ctx, v.paths.Run, func(ctx context.Context) error {
				return runWithDiscovery(ctx, v.ports.Run, func(ctx context.Context) error {
					return runWithDiscovery(ctx, v.dns.Run, func(ctx context.Context) error {
						return runWithDiscovery(ctx, v.subnets.Run, func(ctx context.Context) error {
							return runWithDiscovery(ctx, v.exits.Run, func(ctx context.Context) error {
								return runWithDiscovery(ctx, v.roaming.Run, v.control.Run)
							})
						})
					})
				})
			})
		})
	})
}
func (s controlSlot) Status() control.ClientStatus {
	if v := s.get(); v != nil {
		return v.control.Status()
	}
	return control.ClientStatus{}
}

type netmapSlot struct{ *sessionSlot }

func (s netmapSlot) BuildSubscribeRequest(ctx context.Context, version controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	v := s.get()
	if v == nil {
		return nil, ErrStartup
	}
	return v.receiver.BuildSubscribeRequest(ctx, version)
}
func (s netmapSlot) HandleNetmap(ctx context.Context, env *controlv1.NetmapEnvelope) error {
	v := s.get()
	if v == nil {
		return ErrStartup
	}
	return v.receiver.HandleNetmap(ctx, env)
}
func (s netmapSlot) CheckLease(ctx context.Context) bool {
	v := s.get()
	return v != nil && v.receiver.CheckLease(ctx)
}
func (s netmapSlot) SeedRevisionFloor(floor uint64) error {
	v := s.get()
	if v == nil {
		return ErrStartup
	}
	return v.receiver.SeedRevisionFloor(floor)
}
func (s netmapSlot) Detach() {
	if v := s.get(); v != nil {
		v.views.Detach()
		v.exits.clearView()
		v.receiver.Detach()
	}
}

func (s netmapSlot) DetachContext(ctx context.Context) error {
	v := s.get()
	if v == nil {
		return nil
	}
	v.views.Detach()
	v.exits.clearView()
	return v.receiver.DetachContext(ctx)
}
