// Package adapters projects installed overlay authority into local diagnostics
// and echo authorization without exposing transport or private key material.
package adapters

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controlproto"
)

var ErrInvalidView = errors.New("adapters: invalid installed view")

// InstalledView is one coherent, successfully installed generation (ADR-055).
// Deadline must be the effective monotonic cutoff, including self/peer key
// expiry minus the ADR-045 margin and the unextended snapshot lease. It must
// not be reconstructed from the diagnostic LeaseExpiresUnixS timestamp.
type InstalledView struct {
	Installation install.Status
	Netmap       netmap.StatusSnapshot
	Peers        []netmap.AuthorizedPeer
	Deadline     time.Time
	// KeyExpiresUnixS is the expiry of this node's own key.
	KeyExpiresUnixS int64
	// DNSDomain completes a peer name, or is empty while DNS is off (ADR-209).
	DNSDomain string
}

// InstalledSource atomically returns a copied generation and its lifetime.
// Its owner cancels the lifetime BEFORE replacement, rejection, gate closure,
// down, detach or isolation, and never solely on controller disconnection.
// The context deadline is no later than InstalledView.Deadline (AB-12/13).
type InstalledSource interface {
	Installed() (InstalledView, context.Context)
}

// Views owns volatile generation lifetimes. The serialized installation owner
// must Detach before starting a deny barrier and Publish only after successful
// installation and gate opening. Diagnostic polling cannot replace these hooks.
type Views struct {
	mu       sync.Mutex
	parent   context.Context
	view     InstalledView
	lifetime context.Context
	cancel   context.CancelCauseFunc
}

func NewViews(parent context.Context) (*Views, error) {
	if parent == nil {
		return nil, ErrInvalidView
	}
	return &Views{parent: parent}, nil
}

// Publish invalidates old authority even if the new generation is rejected.
// Publication grants no packet permission and never performs host mutation.
func (v *Views) Publish(view InstalledView) error {
	if v == nil {
		return ErrInvalidView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.detachLocked()
	if v.parent == nil || v.parent.Err() != nil || !validView(view) {
		return ErrInvalidView
	}
	v.view = cloneView(view)
	deadline, stop := context.WithDeadline(v.parent, view.Deadline)
	lifetime, cancel := context.WithCancelCause(deadline)
	v.lifetime = lifetime
	v.cancel = func(cause error) { cancel(cause); stop() }
	return nil
}

func (v *Views) Installed() (InstalledView, context.Context) {
	if v == nil {
		return InstalledView{}, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.lifetime == nil || v.lifetime.Err() != nil {
		return InstalledView{}, nil
	}
	return cloneView(v.view), v.lifetime
}

// CancelProbes is the runtime hook used before down/teardown (ADR-109).
func (v *Views) CancelProbes() { v.Detach() }

// Detach drops volatile authority while leaving durable revision state alone.
func (v *Views) Detach() {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.detachLocked()
}

func (v *Views) detachLocked() {
	if v.cancel != nil {
		v.cancel(control.ErrCauseViewRevoked)
	}
	v.view, v.lifetime, v.cancel = InstalledView{}, nil, nil
}

func cloneView(v InstalledView) InstalledView {
	v.Installation.OwnAddresses = slices.Clone(v.Installation.OwnAddresses)
	v.Peers = slices.Clone(v.Peers)
	for i := range v.Peers {
		v.Peers[i].Addresses = slices.Clone(v.Peers[i].Addresses)
		v.Peers[i].EchoAddresses = slices.Clone(v.Peers[i].EchoAddresses)
	}
	return v
}

func validView(v InstalledView) bool {
	i, n := v.Installation, v.Netmap
	if !i.Started || !i.GateOpen || i.IsolationFailed || !i.HasActiveSessionSnapshot || !n.HasInstalled || n.LeaseExpired || v.Deadline.IsZero() || !time.Now().Before(v.Deadline) ||
		i.ActiveEpoch == 0 || i.ActiveSeq == 0 || i.ActivePolicyRevision == 0 || i.ActiveEpoch != n.HistoryEpoch || i.ActiveSeq != n.Seq || i.ActivePolicyRevision != n.PolicyRevision ||
		i.LeaseExpiresUnixS <= 0 || i.LeaseExpiresUnixS != n.LeaseExpiresUnixS || len(v.Peers) > controlproto.MaxPeersPerView || len(i.OwnAddresses) > 2 {
		return false
	}
	ownAddrs := make(map[netip.Addr]bool, len(i.OwnAddresses))
	for _, p := range i.OwnAddresses {
		if !p.IsValid() || !validAddress(p.Addr()) || p.Bits() != p.Addr().BitLen() || ownAddrs[p.Addr()] {
			return false
		}
		ownAddrs[p.Addr()] = true
	}
	ids := make(map[string]bool, len(v.Peers))
	keys := make(map[[32]byte]bool, len(v.Peers))
	addresses := make(map[netip.Addr]bool, len(v.Peers)*2)
	for _, p := range v.Peers {
		if controlproto.ValidateCanonicalUUID(p.NodeID) != nil || ids[p.NodeID] || keys[p.NodePublicKey] || p.NodePublicKey == ([32]byte{}) || len(p.Addresses) == 0 || len(p.Addresses) > 2 || p.LeaseExpiresUnixS != i.LeaseExpiresUnixS {
			return false
		}
		ids[p.NodeID], keys[p.NodePublicKey] = true, true
		if len(p.EchoAddresses) > len(p.Addresses) {
			return false
		}
		for j, addr := range p.EchoAddresses {
			if !slices.Contains(p.Addresses, addr) || slices.Contains(p.EchoAddresses[:j], addr) {
				return false
			}
		}
		for _, addr := range p.Addresses {
			if !validAddress(addr) || addresses[addr] || ownAddrs[addr] {
				return false
			}
			addresses[addr] = true
		}
	}
	return true
}

func validAddress(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == ""
}
