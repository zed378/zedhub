package bootstrap

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/disco"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
	discowire "github.com/zed378/zedhub/internal/disco"
)

const (
	discoPacketQueue = 16
	// One line per reason and minute at most (initial value): a flood of bad
	// packets must not become a flood of log lines (P2-02 section 20, AB-07).
	discoEventInterval = time.Minute
)

// discoEvents receives fixed categories only (AB-21).
type discoEvents interface {
	Disco(event, reason string, failed bool)
}

// discoService connects the probe manager to the WireGuard socket, the netmap
// and the control stream (P2-02 section 12). Until P2-03 uses the manager, it
// only answers authenticated probes of authorized peers and never starts one.
type discoService struct {
	networkID, nodeID string
	manager           *disco.Manager
	source            muxBindSource
	events            discoEvents
	packets           chan disco.Packet
	rebind            chan struct{}
	dropped           atomic.Uint64
	eventInterval     time.Duration
}

// lateHints breaks the construction cycle: the manager sends hints through the
// control client, and the client reports hints to the manager.
type lateHints struct {
	client atomic.Pointer[control.Client]
}

func (h *lateHints) RequestCallMeMaybe(ctx context.Context, peerNodeID string) error {
	client := h.client.Load()
	if client == nil {
		return control.ErrDiscoUnavailable
	}
	return client.RequestCallMeMaybe(ctx, peerNodeID)
}

func newDisco(networkID, nodeID string, dataplane any, keys disco.KeyDeriver, hints disco.HintRequester, events discoEvents) (*discoService, error) {
	s := &discoService{
		networkID:     networkID,
		nodeID:        nodeID,
		events:        events,
		packets:       make(chan disco.Packet, discoPacketQueue),
		rebind:        make(chan struct{}, 1),
		eventInterval: discoEventInterval,
	}
	s.source, _ = dataplane.(muxBindSource)
	manager, err := disco.New(s, s, keys, hints, disco.WithLocalPort(s.localPort))
	if err != nil {
		return nil, err
	}
	s.manager = manager
	return s, nil
}

func (s *discoService) mux() *wg.MuxBind {
	if s.source == nil {
		return nil
	}
	return s.source.MuxBind()
}

func (s *discoService) localPort() uint16 {
	if m := s.mux(); m != nil {
		return m.Port()
	}
	return 0
}

// SendDisco implements disco.Sender on the socket of the current device.
func (s *discoService) SendDisco(dst netip.AddrPort, packet [discowire.WireBytes]byte) error {
	m := s.mux()
	if m == nil {
		return net.ErrClosed
	}
	return m.SendDisco(dst, packet)
}

// DiscoPackets implements disco.PacketSource. The queue outlives a device, so
// the manager keeps running while the device is replaced.
func (s *discoService) DiscoPackets() <-chan disco.Packet { return s.packets }

// hint and keyAnswer run on the control receive loop and must not block.
func (s *discoService) hint(sourceNodeID string) { s.manager.HandleHint(sourceNodeID) }

func (s *discoService) keyAnswer(accepted bool) {
	if s.events == nil {
		return
	}
	if accepted {
		s.events.Disco("disco_key", "registered", false)
		return
	}
	s.events.Disco("disco_key", "refused", true)
}

// clearPeers drops every derived key and pending probe at once.
func (s *discoService) clearPeers() { s.manager.SetPeers(s.networkID, s.nodeID, nil) }

func (s *discoService) setPeers(c agentnetmap.CandidateView) {
	views := c.EffectiveView.GetPeers()
	peers := make([]disco.Peer, 0, len(views))
	for _, v := range views {
		// A peer on protocol 1.0 has no disco key and gets no probe (AB-10).
		if len(v.GetDiscoPublicKey()) != discowire.PublicKeyBytes {
			continue
		}
		peers = append(peers, disco.Peer{NodeID: v.GetNodeId(), DiscoPublicKey: [discowire.PublicKeyBytes]byte(v.GetDiscoPublicKey())})
	}
	s.manager.SetPeers(s.networkID, s.nodeID, peers)
	select {
	case s.rebind <- struct{}{}:
	default:
	}
}

// Run answers probes until ctx ends. It leaves no derived key behind.
func (s *discoService) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		s.clearPeers()
	}()
	wg.Go(func() { s.pump(ctx) })
	wg.Go(func() { s.report(ctx) })
	return s.manager.Run(ctx)
}

// pump moves packets from the socket of the current device to the manager. A
// new device always comes with an installed view, which signals rebind.
func (s *discoService) pump(ctx context.Context) {
	for {
		var in <-chan wg.DiscoPacket
		if m := s.mux(); m != nil {
			in = m.DiscoPackets()
		}
		select {
		case <-ctx.Done():
			return
		case <-s.rebind:
		case p := <-in:
			select {
			case s.packets <- disco.Packet{From: p.From, Data: p.Data}:
			default:
				s.dropped.Add(1)
			}
		}
	}
}

// report writes which categories occurred since the last interval.
func (s *discoService) report(ctx context.Context) {
	if s.events == nil {
		return
	}
	ticker := time.NewTicker(s.eventInterval)
	defer ticker.Stop()
	last := s.manager.Stats()
	lastDropped := s.dropped.Load()
	lastMux, lastMuxDropped := s.muxDropped()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now, dropped := s.manager.Stats(), s.dropped.Load()
		mux, muxDropped := s.muxDropped()
		if mux != lastMux {
			lastMuxDropped = 0
		}
		queueFull := dropped != lastDropped || muxDropped != lastMuxDropped || now.DroppedConfirmQ != last.DroppedConfirmQ
		for _, e := range []struct {
			event, reason string
			failed        bool
			occurred      bool
		}{
			{"disco_probe", "none", false, now.Confirmed != last.Confirmed},
			{"disco_probe", "malformed", true, now.DroppedMalformed != last.DroppedMalformed},
			{"disco_probe", "rate_limited", true, now.DroppedRateLimit != last.DroppedRateLimit},
			{"disco_probe", "unknown_peer", true, now.DroppedUnknown != last.DroppedUnknown},
			{"disco_probe", "auth_failed", true, now.DroppedAuthFailed != last.DroppedAuthFailed},
			{"disco_probe", "replay", true, now.DroppedReplay != last.DroppedReplay},
			{"disco_probe", "mismatch", true, now.DroppedMismatch != last.DroppedMismatch},
			{"disco_probe", "queue_full", true, queueFull},
			{"disco_probe", "other", true, now.DroppedSendFailed != last.DroppedSendFailed},
			{"disco_hint", "accepted", false, now.HintsAccepted != last.HintsAccepted},
			{"disco_hint", "cooldown", true, now.DroppedHintCool != last.DroppedHintCool},
			{"disco_hint", "unknown_peer", true, now.DroppedHintUnk != last.DroppedHintUnk},
			{"disco_hint", "other", true, now.DroppedHintQ != last.DroppedHintQ},
		} {
			if e.occurred {
				s.events.Disco(e.event, e.reason, e.failed)
			}
		}
		last, lastDropped, lastMux, lastMuxDropped = now, dropped, mux, muxDropped
	}
}

func (s *discoService) muxDropped() (*wg.MuxBind, uint64) {
	m := s.mux()
	if m == nil {
		return nil, 0
	}
	return m, m.DroppedDisco()
}

// discoApplier keeps the probe manager on the installed view. Any doubt about
// the view removes all peers, because a probe must never reach a peer that the
// netmap does not contain (AB-10, AB-12).
type discoApplier struct {
	agentnetmap.ViewApplier
	disco *discoService
}

func (a discoApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	if err := a.ViewApplier.ApplyView(ctx, c); err != nil {
		a.disco.clearPeers()
		return err
	}
	a.disco.setPeers(c)
	return nil
}

func (a discoApplier) OnIntegrityError(ctx context.Context, err error) {
	a.disco.clearPeers()
	a.ViewApplier.OnIntegrityError(ctx, err)
}
