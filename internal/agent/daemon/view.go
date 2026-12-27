package daemon

import (
	"context"
	"net/netip"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type barrier interface {
	Apply(context.Context, admission.View, [32]byte) error
	CloseGateOnExpiry(context.Context) error
}
type viewApplier struct {
	installer barrier
	machine   [32]byte
	local     admission.LocalIdentity
}

func (a viewApplier) OnIntegrityError(ctx context.Context, _ error) {
	// The installer isolates the owned link if gate closure fails (ADR-055).
	_ = a.installer.CloseGateOnExpiry(ctx)
}
func (a viewApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	s := c.EffectiveView
	if s == nil {
		return ErrBinding
	}
	// The packet filter cannot enforce these rules before P3-07, so the view is
	// refused instead of installed without them (ADR-202).
	if s.GetPolicyFilter() != nil {
		return ErrBinding
	}
	if err := controlproto.ValidateStrictP1SnapshotForVersion(s, a.local.NetworkID, a.local.NodeID, c.ProtocolMinor); err != nil {
		return ErrBinding
	}
	self := s.GetSelf()
	v := admission.View{NetworkID: a.local.NetworkID, RecipientNodeID: a.local.NodeID, HistoryEpoch: c.HistoryEpoch, Seq: c.Seq, PolicyRevision: c.PolicyRevision, IsSnapshot: c.IsSnapshot, EnvelopeDigest: c.EnvelopeDigest, AuthDigest: c.AuthDigest}
	// ADR-045/AB-13: conversion and installation consume the receiver's lease;
	// a later wall-clock sample must never create a new monotonic deadline.
	v.MonotonicDeadline = c.MonotonicDeadline
	if c.IsSnapshot {
		v.LeaseIssuedUnixS = c.LeaseIssuedUnixS
		v.LeaseExpiresUnixS = c.LeaseExpiresUnixS
	} else {
		// ADR-045/051: the receiver retains the snapshot lease, but delta
		// admission must not treat that metadata as a lease refresh (P1-10).
		if c.Seq == 0 {
			return ErrBinding
		}
		v.BaseSeq = c.Seq - 1
	}
	v.Self = admission.SelfConfig{NodeID: self.GetNodeId(), NetworkID: self.GetNetworkId(), LifecycleState: admissionLifecycle(self.GetLifecycleState()), NodeKeyExpiresUnixS: self.GetNodeKeyExpiresUnixS()}
	copy(v.Self.NodePublicKey[:], self.GetNodePublicKey())
	var err error
	v.Self.Addresses, err = prefixes(self.GetAddresses())
	if err != nil {
		return ErrBinding
	}
	for _, p := range s.GetPeers() {
		peer := admission.PeerConfig{NodeID: p.GetNodeId(), LifecycleState: admissionLifecycle(p.GetLifecycleState()), NodeKeyExpiresUnixS: p.GetNodeKeyExpiresUnixS(), MayInitiateEcho: p.GetMayInitiateEcho()}
		copy(peer.NodePublicKey[:], p.GetNodePublicKey())
		peer.AllowedIPs, err = prefixes(p.GetAllowedIps())
		if err != nil {
			return ErrBinding
		}
		for _, raw := range p.GetEndpoints() {
			ep, e := netip.ParseAddrPort(raw)
			if e != nil {
				return ErrBinding
			}
			peer.Endpoints = append(peer.Endpoints, ep)
		}
		v.Peers = append(v.Peers, peer)
	}
	for _, g := range s.GetInboundGrants() {
		ips, e := prefixes(g.GetSourceIps())
		if e != nil {
			return ErrBinding
		}
		v.InboundGrants = append(v.InboundGrants, admission.InboundGrant{GrantID: g.GetGrantId(), SourceNodeID: g.GetSourceNodeId(), SourceIPs: ips})
	}
	return a.installer.Apply(ctx, v, a.machine)
}

func admissionLifecycle(s controlv1.NodeLifecycleState) admission.NodeLifecycleState {
	switch s {
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE:
		return admission.LifecycleActive
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_PENDING:
		return admission.LifecyclePending
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED:
		return admission.LifecycleDisabled
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_EXPIRED:
		return admission.LifecycleExpired
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_REMOVED:
		return admission.LifecycleRemoved
	default:
		return admission.LifecycleUnspecified
	}
}
func prefixes(raw []string) ([]netip.Prefix, error) {
	result := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, ErrBinding
		}
		result = append(result, p)
	}
	return result, nil
}
