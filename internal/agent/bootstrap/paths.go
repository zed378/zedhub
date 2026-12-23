package bootstrap

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/disco"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/path"
	"github.com/zed378/zedhub/internal/agent/prober"
	"github.com/zed378/zedhub/internal/agent/publisher"
	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/agent/relayselect"
	"github.com/zed378/zedhub/internal/agent/wg"
	discowire "github.com/zed378/zedhub/internal/disco"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// candidateSource is the part of discovery that the publisher reads.
type candidateSource interface {
	Snapshot() candidate.Snapshot
	Changes() <-chan struct{}
}

type pathDeps struct {
	networkID, nodeID string
	dataplane         any
	relayMaps         relayselect.RelayMapReader
	relayRoots        *x509.CertPool // nil means the system roots (ADR-177)
	proxy             *control.ProxyConfig
	signer            relayclient.ProofSigner
	disco             disco.Prober
	events            discoEvents
}

// pathService connects home relay selection, relay and direct paths, candidate
// probing and publishing to the control stream and the netmap (P2-03 U5, P2-06
// U6, P2-07 U5).
type pathService struct {
	events    discoEvents
	discovery candidateSource // set once before Run
	client    atomic.Pointer[control.Client]
	overlay   atomic.Pointer[[]netip.Prefix]

	manager   *path.Manager
	selector  *relayselect.Service
	publisher *publisher.Publisher
	prober    *prober.Prober
}

func newPaths(d pathDeps) (*pathService, error) {
	s := &pathService{events: d.events}
	source, _ := d.dataplane.(muxBindSource)
	support, _ := d.dataplane.(interface{ SupportsPeerPaths() bool })
	s.selector = relayselect.NewService(relayselect.Config{
		RelayMaps: d.relayMaps,
		Proxy:     d.proxy,
		OnEvent: func(e relayselect.Event) {
			s.event("home_relay", string(e.Kind), e.Kind == relayselect.EventLost || e.Kind == relayselect.EventRefused)
		},
	})
	var err error
	s.prober, err = prober.New(d.disco, prober.WithHostAddrs(hostAddrs))
	if err != nil {
		return nil, err
	}
	cfg := path.Config{
		Direct:  s.prober,
		Overlay: s.overlayPrefixes,
		OnSelect: func(e path.Event) {
			s.event("path_select", string(e), e == path.EventFallback || e == path.EventDirectRejected)
		},
		NewRelay: func(authorized func([wg.KeySize]byte) bool) (path.Relay, error) {
			return relayclient.New(relayclient.Config{
				NetworkID:      d.networkID,
				SourceNodeID:   d.nodeID,
				TokenFetcher:   s,
				ProofSigner:    d.signer,
				RootCAs:        d.relayRoots,
				Proxy:          d.proxy,
				AuthorizedPeer: authorized,
			})
		},
		Bind: func() path.Bind {
			if source != nil {
				if m := source.MuxBind(); m != nil {
					return m
				}
			}
			return nil
		},
		Supported:   func() bool { return support != nil && support.SupportsPeerPaths() },
		OnHomeState: s.selector.SetHomeConnState,
		OnAnnounce:  func() { s.publisher.NotifyHomeRelay() },
		OnRelayPath: func(up bool) {
			if up {
				s.event("relay_path", "up", false)
			} else {
				s.event("relay_path", "down", true)
			}
		},
	}
	if t, ok := d.dataplane.(interface {
		Traffic(context.Context) (map[[wg.KeySize]byte]wg.PeerTraffic, error)
	}); ok {
		cfg.Traffic = t.Traffic
	}
	s.manager, err = path.New(cfg)
	if err != nil {
		return nil, err
	}
	s.publisher, err = publisher.New(publisher.Config{
		Transport: s,
		Candidates: func() candidate.Snapshot {
			return s.discovery.Snapshot()
		},
		Overlay:   s.overlayPrefixes,
		HomeRelay: s.manager.AnnouncedHome,
		OnEvent: func(category, reason string, failed bool) {
			// The selector reports a refusal itself.
			if category != "home_relay" || reason != "refused" {
				s.event(category, reason, failed)
			}
		},
		OnHomeRelayRefused: s.selector.NotifyRefused,
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *pathService) event(category, reason string, failed bool) {
	if s.events != nil {
		s.events.Disco(category, reason, failed)
	}
}

func (s *pathService) overlayPrefixes() []netip.Prefix {
	if p := s.overlay.Load(); p != nil {
		return *p
	}
	return nil
}

// The client is created after this service, so its calls go through here.

func (s *pathService) RequestRelayTokens(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error) {
	c := s.client.Load()
	if c == nil {
		return nil, control.ErrPathsUnavailable
	}
	return c.RequestRelayTokens(ctx, relayID, destNodeIDs)
}

func (s *pathService) SetHomeRelay(ctx context.Context, relayID string) (bool, error) {
	c := s.client.Load()
	if c == nil {
		return false, control.ErrPathsUnavailable
	}
	return c.SetHomeRelay(ctx, relayID)
}

func (s *pathService) PublishCandidates(ctx context.Context, candidates []*controlv1.PublishedCandidate) (int, error) {
	c := s.client.Load()
	if c == nil {
		return 0, control.ErrPathsUnavailable
	}
	return c.PublishCandidates(ctx, candidates)
}

// onStream runs on the control receive loop and must not block.
func (s *pathService) onStream(ready bool) {
	s.publisher.StreamReady(ready)
	if ready {
		s.manager.ControllerReady()
	}
}

func (s *pathService) prepare(c agentnetmap.CandidateView) map[string]bool {
	return s.manager.Prepare(c.EffectiveView, c.ProtocolMinor)
}

func (s *pathService) installed(c agentnetmap.CandidateView) {
	overlay := overlayExclusions(c.EffectiveView)
	s.overlay.Store(&overlay)
	s.manager.Installed(c.EffectiveView, c.ProtocolMinor)
	s.prober.SetPeers(probeInputs(c), overlay)
	s.selector.NotifyRelayMapChanged()
}

// clear stops all paths and probes at once.
func (s *pathService) clear() {
	s.manager.Clear()
	s.prober.SetPeers(nil, s.overlayPrefixes())
	s.selector.NotifyRelayMapChanged()
}

// Run runs all parts until ctx ends and joins them. A part that ends early
// leaves its peers without a path; it never opens another one (AB-10).
func (s *pathService) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for _, run := range []func(context.Context) error{s.manager.Run, s.selector.Run, s.publisher.Run, s.prober.Run} {
		wg.Go(func() { _ = run(ctx) })
	}
	wg.Go(func() { s.forward(ctx) })
	wg.Go(func() { s.report(ctx) })
	wg.Wait()
	return ctx.Err()
}

func (s *pathService) forward(ctx context.Context) {
	for {
		home, _ := s.selector.Current()
		s.manager.SetHome(home)
		select {
		case <-ctx.Done():
			return
		case <-s.selector.Changes():
		case <-s.discovery.Changes():
			s.publisher.NotifyCandidates()
		}
	}
}

// report writes which probe categories occurred since the last interval.
func (s *pathService) report(ctx context.Context) {
	ticker := time.NewTicker(discoEventInterval)
	defer ticker.Stop()
	last := s.prober.Stats()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := s.prober.Stats()
		for _, e := range []struct {
			reason           string
			failed, occurred bool
		}{
			{"confirmed", false, now.Confirmed != last.Confirmed},
			{"dormant", true, now.Dormant != last.Dormant},
			{"stale_evicted", true, now.StaleEvicted != last.StaleEvicted},
			{"candidate_refused", true, now.CandidatesRefused != last.CandidatesRefused},
			{"probe_rate_limited", true, now.RateLimited != last.RateLimited || now.DestTableFull != last.DestTableFull},
			{"hint_requested", false, now.HintsRequested != last.HintsRequested},
		} {
			if e.occurred {
				s.event("prober", e.reason, e.failed)
			}
		}
		last = now
	}
}

// pathApplier keeps paths and probes on the installed view. Any doubt about the
// view removes them all (AB-10, AB-12).
type pathApplier struct {
	agentnetmap.ViewApplier
	paths *pathService
}

func (a pathApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	if err := a.ViewApplier.ApplyView(ctx, c); err != nil {
		a.paths.clear()
		return err
	}
	a.paths.installed(c)
	return nil
}

func (a pathApplier) OnIntegrityError(ctx context.Context, err error) {
	a.paths.clear()
	a.ViewApplier.OnIntegrityError(ctx, err)
}

func probeInputs(c agentnetmap.CandidateView) []prober.PeerInput {
	if c.ProtocolMinor < 1 {
		return nil
	}
	views := c.EffectiveView.GetPeers()
	inputs := make([]prober.PeerInput, 0, len(views))
	for _, v := range views {
		in := prober.PeerInput{
			NodeID:      v.GetNodeId(),
			HasDiscoKey: len(v.GetDiscoPublicKey()) == discowire.PublicKeyBytes,
			Candidates:  v.GetCandidates(),
		}
		if eps := v.GetEndpoints(); len(eps) == 1 {
			in.AdminEndpoint = eps[0]
		}
		inputs = append(inputs, in)
	}
	return inputs
}

// overlayExclusions returns the overlay addresses that this node knows: its own,
// those of its peers, and the IPv6 network (P2-03 section 12.2).
func overlayExclusions(view *controlv1.NetmapSnapshot) []netip.Prefix {
	var out []netip.Prefix
	for _, raw := range view.GetSelf().GetAddresses() {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		out = append(out, p)
		if p.Addr().Is6() {
			if network, err := p.Addr().Prefix(48); err == nil {
				out = append(out, network)
			}
		}
	}
	for _, peer := range view.GetPeers() {
		for _, raw := range peer.GetAllowedIps() {
			if p, err := netip.ParsePrefix(raw); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// hostAddrs returns every address of this host, also those of the overlay
// interface, so that no peer can make the host probe itself (AB-07).
func hostAddrs() []netip.Addr {
	raw, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, a := range raw {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}
