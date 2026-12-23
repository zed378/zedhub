package netmap

import (
	"context"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/candidateaddr"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

var _ transport.PathService = (*Hub)(nil)

// publishedPaths is what one node last published on its current stream. It lives
// in subscriberState, so it ends with the stream and never reaches the database
// (ADR-180). Peers get no delta for that end: a short reconnect must not make
// them drop a path that still works.
type publishedPaths struct {
	homeRelay string
	// Accepted entries in canonical text, reflexive before local.
	candidates []string
	// The node published on this stream. Until then peers may still hold values
	// from its previous stream.
	announced bool
}

// SetHomeRelay stores the relay that the node of this stream uses. Only a relay
// of the map that the node was sent counts, so a node cannot make its peers look
// for an unknown relay (AB-08).
func (h *Hub) SetHomeRelay(networkID, nodeID store.ID, streamID uint64, relayID string) bool {
	return h.publish(networkID, nodeID, streamID, func(sub *subscriberState, p *publishedPaths) bool {
		if relayID != "" && !hasRelay(sub.lastView.GetRelayMap(), relayID) {
			return false
		}
		p.homeRelay = relayID
		return true
	})
}

// PublishCandidates replaces the candidates of the node of this stream and
// returns how many were kept. Forbidden addresses and overlay addresses are
// dropped here, so no peer is asked to probe them (AB-07).
func (h *Hub) PublishCandidates(networkID, nodeID store.ID, streamID uint64, cands []*controlv1.PublishedCandidate) int {
	var kept []string
	h.publish(networkID, nodeID, streamID, func(sub *subscriberState, p *publishedPaths) bool {
		if len(sub.overlay) == 0 {
			// Without the overlay prefixes nothing can be checked.
			return false
		}
		for _, class := range []controlv1.CandidateClass{
			controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE,
			controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL,
		} {
			for _, c := range cands {
				if c.GetClass() != class || len(kept) == controlproto.MaxCandidatesPerPeer {
					continue
				}
				ap, err := candidateaddr.Parse(c.GetAddrPort())
				if err != nil || candidateaddr.Check(ap, sub.overlay...) != nil || slices.Contains(kept, c.GetAddrPort()) {
					continue
				}
				kept = append(kept, c.GetAddrPort())
			}
		}
		p.candidates = kept
		return true
	})
	return len(kept)
}

// publish runs set for the current stream of the node and marks the network when
// the stored value changed. The first publish of a stream always counts: an empty
// one equals the initial value, but has to clear what the previous stream left at
// the peers.
func (h *Hub) publish(networkID, nodeID store.ID, streamID uint64, set func(*subscriberState, *publishedPaths) bool) bool {
	h.subsMu.Lock()
	sub := h.subs[nodeID]
	h.subsMu.Unlock()
	if sub == nil || sub.networkID != networkID || sub.streamID != streamID || sub.protocolMinor < 1 {
		return false
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if !sub.initialized {
		return false
	}
	h.subsMu.Lock()
	defer h.subsMu.Unlock()
	// A replaced stream must not write over its successor.
	if h.subs[nodeID] != sub {
		return false
	}
	next := sub.paths
	if !set(sub, &next) {
		return false
	}
	next.announced = true
	if !sub.paths.announced || next.homeRelay != sub.paths.homeRelay || !slices.Equal(next.candidates, sub.paths.candidates) {
		sub.paths = next
		h.pathsChanged[networkID] = struct{}{}
	}
	return true
}

// addPaths fills in the home relay and the candidates of each peer in snap. snap
// holds only peers that the recipient may see, so nothing else can leak (AB-12).
func (h *Hub) addPaths(snap *controlv1.NetmapSnapshot, networkID store.ID, minor uint32) {
	if minor < 1 {
		return
	}
	h.subsMu.Lock()
	defer h.subsMu.Unlock()
	for _, peer := range snap.GetPeers() {
		peer.HomeRelayId, peer.Candidates = "", nil
		id, err := store.ParseID(peer.GetNodeId())
		if err != nil {
			continue
		}
		sub := h.subs[id]
		if sub == nil || sub.networkID != networkID {
			continue
		}
		if hasRelay(snap.GetRelayMap(), sub.paths.homeRelay) {
			peer.HomeRelayId = sub.paths.homeRelay
		}
		// The administrator's endpoint counts toward the limit (ADR-169).
		room := controlproto.MaxCandidatesPerPeer - len(peer.GetEndpoints())
		for _, c := range sub.paths.candidates {
			if len(peer.Candidates) < room && !slices.Contains(peer.GetEndpoints(), c) {
				peer.Candidates = append(peer.Candidates, c)
			}
		}
		slices.Sort(peer.Candidates)
	}
}

// dispatchPathChanges sends one delta per stream for everything published since
// the last poll, so many roaming nodes cost one queue entry and not one each
// (AB-05). It starts from the last sent view and not from the database, so it
// can never change what the recipient is authorized for.
func (h *Hub) dispatchPathChanges(ctx context.Context) {
	h.subsMu.Lock()
	changed := h.pathsChanged
	h.pathsChanged = make(map[store.ID]struct{})
	var targets []*subscriberState
	for _, sub := range h.subs {
		if _, ok := changed[sub.networkID]; ok && sub.protocolMinor >= 1 {
			targets = append(targets, sub)
		}
	}
	h.subsMu.Unlock()

	for _, sub := range targets {
		if ctx.Err() != nil {
			return
		}
		sub.mu.Lock()
		if sub.initialized {
			next := proto.Clone(sub.lastView).(*controlv1.NetmapSnapshot)
			h.addPaths(next, sub.networkID, sub.protocolMinor)
			if err := h.sendDeltaLocked(sub, next, sub.policyRevision, h.now().UTC()); err != nil {
				sub.initialized = false
				sub.cancel()
			}
		}
		sub.mu.Unlock()
	}
}

func hasRelay(rm *controlv1.RelayMap, id string) bool {
	return id != "" && slices.ContainsFunc(rm.GetRelays(), func(r *controlv1.RelayEntry) bool { return r.GetRelayId() == id })
}

func overlayPrefixes(n store.Network) []netip.Prefix {
	v4, err4 := netip.ParsePrefix(n.IPv4Prefix)
	v6, err6 := netip.ParsePrefix(n.IPv6ULAPrefix)
	if err4 != nil || err6 != nil {
		return nil
	}
	return []netip.Prefix{v4, v6}
}
