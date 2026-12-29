package netmap

import (
	"context"
	"slices"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	// peerExpiryMinor is the first protocol version that removes an expired peer
	// alone. Older versions close the whole gate (ADR-205).
	peerExpiryMinor = 3
	// PeerExpiryLead is how long before its cutoff a peer is taken out (initial
	// value). The kernel timer of the gate still ends at the first cutoff, so a
	// stopped agent keeps no expired peer. The lead leaves time to replace the
	// view before that timer ends.
	PeerExpiryLead = 5 * time.Second
)

// peerCutoff is the end of one peer key on the monotonic clock.
type peerCutoff struct {
	key       string
	expiresAt int64
	at        time.Time
}

// peerCutoffs keeps the earlier cutoff of an unchanged key, so a wall clock that
// is set back cannot extend it (ADR-045, AB-13).
func peerCutoffs(snap *controlv1.NetmapSnapshot, prev map[string]peerCutoff, monoNow time.Time, wallNow, issued int64) map[string]peerCutoff {
	out := make(map[string]peerCutoff, len(snap.GetPeers()))
	for _, peer := range snap.GetPeers() {
		expiry := peer.GetNodeKeyExpiresUnixS()
		c := peerCutoff{
			key:       string(peer.GetNodePublicKey()),
			expiresAt: expiry,
			at:        monoNow.Add(min(remainingKeyLease(expiry, wallNow), remainingKeyLease(expiry, issued))),
		}
		if old, ok := prev[peer.GetNodeId()]; ok && old.key == c.key && old.expiresAt == expiry && old.at.Before(c.at) {
			c.at = old.at
		}
		out[peer.GetNodeId()] = c
	}
	return out
}

// withoutExpiredPeers returns the view without the peers that are due, and the
// time until which the rest of it is valid.
func withoutExpiredPeers(full *controlv1.NetmapSnapshot, cutoffs map[string]peerCutoff, base, monoNow time.Time) (*controlv1.NetmapSnapshot, time.Time) {
	deadline := base
	due := make(map[string]bool)
	for id, c := range cutoffs {
		if c.at.Sub(monoNow) <= PeerExpiryLead {
			due[id] = true
		} else if c.at.Before(deadline) {
			deadline = c.at
		}
	}
	if len(due) == 0 {
		return full, deadline
	}
	view := proto.Clone(full).(*controlv1.NetmapSnapshot)
	view.Peers = slices.DeleteFunc(view.Peers, func(p *controlv1.PeerView) bool { return due[p.GetNodeId()] })
	view.InboundGrants = slices.DeleteFunc(view.InboundGrants, func(g *controlv1.InboundEchoGrant) bool { return due[g.GetSourceNodeId()] })
	if f := view.GetPolicyFilter(); f != nil {
		dueRule := func(rule *controlv1.PolicyRule) bool { return due[rule.GetPeerNodeId()] }
		f.InboundRules = slices.DeleteFunc(f.InboundRules, dueRule)
		f.OutboundRules = slices.DeleteFunc(f.OutboundRules, dueRule)
		f.InboundExitRules = slices.DeleteFunc(f.InboundExitRules, dueRule)
		f.OutboundExitRules = slices.DeleteFunc(f.OutboundExitRules, dueRule)
		dueRoute := func(rule *controlv1.RouteRule) bool { return due[rule.GetPeerNodeId()] }
		f.InboundRouteRules = slices.DeleteFunc(f.InboundRouteRules, dueRoute)
		f.OutboundRouteRules = slices.DeleteFunc(f.OutboundRouteRules, dueRoute)
	}
	return view, deadline
}

// leaseEndLocked is when the whole view ends: the lease and the own key, and on
// older versions also the first key of a peer.
func (r *Receiver) leaseEndLocked() time.Time {
	if !r.baseDeadline.IsZero() {
		return r.baseDeadline
	}
	return r.monoDeadline
}

func (r *Receiver) peerExpiryDueLocked(monoNow time.Time) bool {
	if r.baseDeadline.IsZero() || !r.peersAvailable || !monoNow.Before(r.baseDeadline) {
		return false
	}
	for _, peer := range r.effectiveView.GetPeers() {
		if r.peerCutoffs[peer.GetNodeId()].at.Sub(monoNow) <= PeerExpiryLead {
			return true
		}
	}
	return false
}

// Reinstall installs the current view again after a local setting changed, such as
// the selected exit. A view that cannot be installed ends, as in CheckLease.
func (r *Receiver) Reinstall(ctx context.Context) error {
	if err := r.applyMu.LockContext(ctx); err != nil {
		return err
	}
	defer r.applyMu.Unlock()
	monoNow := r.monoNow()
	// Before 1.3 a view has no separate end, and those versions carry no exits.
	if !r.hasInstalled || r.leaseExpired || r.baseDeadline.IsZero() || !r.peersAvailable || !monoNow.Before(r.baseDeadline) {
		return nil
	}
	err := r.removeExpiredPeersLocked(ctx, monoNow)
	if err != nil {
		r.endViewLocked(ctx)
	}
	return err
}

// removeExpiredPeersLocked installs the same view again without the peers that
// are due. Its digests stay those of the view that the controller sent.
func (r *Receiver) removeExpiredPeersLocked(ctx context.Context, monoNow time.Time) error {
	effective, deadline := withoutExpiredPeers(r.installedView, r.peerCutoffs, r.baseDeadline, monoNow)
	if err := r.applier.ApplyView(ctx, CandidateView{
		SourceEnvelope:    proto.Clone(r.sourceSnapshot).(*controlv1.NetmapEnvelope),
		EffectiveView:     effective,
		ProtocolMinor:     r.installedMinor,
		EnvelopeDigest:    r.installedEnvDigest,
		AuthDigest:        r.installedAuthDigest,
		HistoryEpoch:      r.installedEpoch,
		Seq:               r.installedSeq,
		PolicyRevision:    r.installedRevision,
		LeaseIssuedUnixS:  r.leaseIssuedUnixS,
		LeaseExpiresUnixS: r.leaseExpiresUnixS,
		LeaseDuration:     deadline.Sub(monoNow),
		MonotonicDeadline: deadline,
		BaseDeadline:      r.baseDeadline,
		PeerExpiry:        true,
	}); err != nil {
		return err
	}
	r.effectiveView, r.monoDeadline, r.peerDeadline = effective, deadline, deadline
	r.updateStatusLocked()
	return nil
}
