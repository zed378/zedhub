package forward

import (
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

var (
	errCapacity  = errors.New("forward: connection capacity exceeded")
	errPairLimit = errors.New("forward: pair limit exceeded")
)

type connKey struct {
	networkID string
	nodeID    string
}

type pairEntry struct {
	adm relaytoken.Admission
}

type pairCloseNotice struct {
	conn   *relayConn
	dstPub [relayproto.RelayNodePubKeySize]byte
	reason relayproto.PairClosedReason
}

// router owns the single lock covering the session registry and every active
// connection's pair map. No network I/O or connQueues lock is ever taken while
// router.mu is held, preventing lock-order deadlocks and head-of-line stalls.
type router struct {
	mu         sync.RWMutex
	verifier   *relaytoken.Verifier
	monoNow    func() time.Time
	metrics    *metrics
	maxConns   int
	maxPairsPC int
	maxPairsG  int

	conns      map[connKey]*relayConn
	totalPairs int
}

func newRouter(verifier *relaytoken.Verifier, monoNow func() time.Time, m *metrics, l limits) *router {
	return &router{
		verifier:   verifier,
		monoNow:    monoNow,
		metrics:    m,
		maxConns:   l.maxConnectionsGlobal,
		maxPairsPC: l.maxPairsPerConnection,
		maxPairsG:  l.maxPairsGlobal,
		conns:      make(map[connKey]*relayConn),
	}
}

// registerOrReplace installs an authenticated connection under (network_id, source_node_id)
// with its initial admitted pair. Any existing connection for that identity is
// returned to be closed with CLOSE(replaced) outside the lock (OD-P205-03).
func (r *router) registerOrReplace(c *relayConn, adm relaytoken.Admission) error {
	key := connKey{networkID: adm.NetworkID, nodeID: adm.SourceNodeID}

	var replaced *relayConn
	var replacedPairs int

	r.mu.Lock()
	existing, isReplacing := r.conns[key]
	if !isReplacing && len(r.conns) >= r.maxConns {
		r.mu.Unlock()
		return errCapacity
	}
	if isReplacing {
		replaced = existing
		replacedPairs = len(existing.pairs)
	}
	projectedPairs := r.totalPairs - replacedPairs + 1
	if projectedPairs > r.maxPairsG {
		r.mu.Unlock()
		return errPairLimit
	}
	if replaced != nil {
		clear(replaced.pairs)
		r.totalPairs -= replacedPairs
		r.metrics.pairsActive.Add(int64(-replacedPairs))
		if replacedPairs > 0 {
			r.metrics.pairClosedDisconnect.Add(uint64(replacedPairs))
		}
	}

	c.key = key
	c.identity = adm.Identity()
	c.pairs = make(map[[relayproto.RelayNodePubKeySize]byte]pairEntry, 4)
	c.pairs[adm.DestNodePubKey] = pairEntry{adm: adm}
	r.conns[key] = c
	r.totalPairs++
	if !isReplacing {
		r.metrics.connectionsActive.Add(1)
	}
	r.metrics.pairsActive.Add(1)
	r.mu.Unlock()

	if replaced != nil {
		replaced.requestClose(relayproto.CloseReasonReplaced)
	}
	return nil
}

// unregister removes c only if the registry still points to c (pointer compare,
// OD-P205-03) so a closing replaced connection never removes its replacement.
func (r *router) unregister(c *relayConn) {
	r.mu.Lock()
	cur, ok := r.conns[c.key]
	if !ok || cur != c {
		r.mu.Unlock()
		return
	}
	dropped := len(c.pairs)
	clear(c.pairs)
	r.totalPairs -= dropped
	delete(r.conns, c.key)
	r.metrics.connectionsActive.Add(-1)
	if dropped > 0 {
		r.metrics.pairsActive.Add(int64(-dropped))
		r.metrics.pairClosedDisconnect.Add(uint64(dropped))
	}
	r.mu.Unlock()
}

// addOrRenewPair adds a directed pair or atomically replaces an existing pair's
// Admission deadline on renewal (SC-P205-06).
func (r *router) addOrRenewPair(c *relayConn, adm relaytoken.Admission) (renewed bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	cur, ok := r.conns[c.key]
	if !ok || cur != c {
		return false, errCapacity
	}
	if _, exists := c.pairs[adm.DestNodePubKey]; exists {
		c.pairs[adm.DestNodePubKey] = pairEntry{adm: adm}
		return true, nil
	}
	if len(c.pairs) >= r.maxPairsPC || r.totalPairs >= r.maxPairsG {
		return false, errPairLimit
	}
	c.pairs[adm.DestNodePubKey] = pairEntry{adm: adm}
	r.totalPairs++
	r.metrics.pairsActive.Add(1)
	return false, nil
}

// forward routes ciphertext from src to the destination connection of the same
// network when (src -> dst) is admitted, unexpired and unrevoked and dst is
// connected (ADR-178). The receiver needs no pair of its own, or the first packet
// to a peer that does not expect it would never arrive; its WireGuard and packet
// filter still check every packet. Every refusal is a silent drop.
func (r *router) forward(src *relayConn, dstPub [relayproto.RelayNodePubKeySize]byte, ciphertext []byte) {
	now := r.monoNow()

	r.mu.Lock()
	curSrc, ok := r.conns[src.key]
	if !ok || curSrc != src {
		r.mu.Unlock()
		return
	}
	sp, hasSrcPair := src.pairs[dstPub]
	if !hasSrcPair {
		r.mu.Unlock()
		r.metrics.droppedPairNotAdmitted.Add(1)
		return
	}
	if reason, ended := r.endReason(sp.adm, now); ended {
		notice := r.removePairLocked(src, dstPub, reason)
		last := len(src.pairs) == 0
		r.mu.Unlock()
		r.metrics.droppedPairNotAdmitted.Add(1)
		src.sendPairClosed(notice.dstPub, notice.reason)
		if last {
			src.requestClose(connCloseReason(reason))
		}
		return
	}

	dstKey := connKey{networkID: src.identity.NetworkID, nodeID: sp.adm.DestNodeID}
	dst, dstOnline := r.conns[dstKey]
	if !dstOnline || dst.identity.SourceNodePubKey != sp.adm.DestNodePubKey {
		r.mu.Unlock()
		r.metrics.droppedDstOffline.Add(1)
		return
	}

	srcPub := src.identity.SourceNodePubKey
	r.mu.Unlock()

	pktLen := uint64(len(ciphertext))
	r.metrics.framesForwardedRx.Add(1)
	r.metrics.bytesForwardedRx.Add(pktLen)

	// Always overwrite sender key with authenticated srcPub (SC-P205-05).
	switch dst.queues.enqueueData(srcPub, ciphertext) {
	case enqueueOK:
		r.metrics.framesForwardedTx.Add(1)
		r.metrics.bytesForwardedTx.Add(pktLen)
	case enqueuePairFull:
		r.metrics.droppedPairQueueFull.Add(1)
	case enqueueConnFull:
		r.metrics.droppedConnQueueFull.Add(1)
	case enqueueGlobalFull:
		r.metrics.droppedGlobalQueueFull.Add(1)
	case enqueueClosed:
		r.metrics.droppedDstOffline.Add(1)
	}
}

// endReason reports whether an admitted pair must end now, and why (ADR-166).
func (r *router) endReason(adm relaytoken.Admission, now time.Time) (relayproto.PairClosedReason, bool) {
	switch {
	case r.verifier.KeyCompromised(adm):
		return relayproto.PairClosedReasonKeyCompromised, true
	case r.verifier.Revoked(adm):
		return relayproto.PairClosedReasonRevoked, true
	case !now.Before(adm.Deadline):
		return relayproto.PairClosedReasonExpired, true
	default:
		return 0, false
	}
}

// connCloseReason maps the end of the last pair to the connection close reason.
func connCloseReason(reason relayproto.PairClosedReason) relayproto.CloseReason {
	if reason == relayproto.PairClosedReasonExpired {
		return relayproto.CloseReasonNormal
	}
	return relayproto.CloseReasonRevoked
}

func (r *router) removePairLocked(c *relayConn, dstPub [relayproto.RelayNodePubKeySize]byte, reason relayproto.PairClosedReason) pairCloseNotice {
	delete(c.pairs, dstPub)
	r.totalPairs--
	r.metrics.pairsActive.Add(-1)
	switch reason {
	case relayproto.PairClosedReasonExpired:
		r.metrics.pairClosedExpired.Add(1)
	case relayproto.PairClosedReasonRevoked:
		r.metrics.pairClosedRevoked.Add(1)
	case relayproto.PairClosedReasonKeyCompromised:
		r.metrics.pairClosedKeyCompromised.Add(1)
	case relayproto.PairClosedReasonPairLimit:
		r.metrics.pairClosedPairLimit.Add(1)
	default:
		r.metrics.pairClosedRefused.Add(1)
	}
	return pairCloseNotice{conn: c, dstPub: dstPub, reason: reason}
}

// sweep checks every admitted pair against Verifier.Revoked and monotonic
// Admission.Deadline (ADR-166, SC-P205-07). Revoked/expired pairs receive
// PAIR_CLOSED; connections left with zero pairs are closed (CLOSE(revoked) if
// any pair on that connection was revoked, otherwise CLOSE(normal)).
func (r *router) sweep() {
	now := r.monoNow()
	var notices []pairCloseNotice
	type connClose struct {
		conn   *relayConn
		reason relayproto.CloseReason
	}
	var toClose []connClose

	r.mu.Lock()
	for _, c := range r.conns {
		reason := relayproto.CloseReasonNormal
		for dstPub, pe := range c.pairs {
			if pairReason, ended := r.endReason(pe.adm, now); ended {
				notices = append(notices, r.removePairLocked(c, dstPub, pairReason))
				if cr := connCloseReason(pairReason); cr != relayproto.CloseReasonNormal {
					reason = cr
				}
			}
		}
		if len(c.pairs) == 0 {
			toClose = append(toClose, connClose{conn: c, reason: reason})
		}
	}
	r.mu.Unlock()

	for _, n := range notices {
		n.conn.sendPairClosed(n.dstPub, n.reason)
	}
	for _, cc := range toClose {
		cc.conn.requestClose(cc.reason)
	}
}

// snapshotConns returns a copy of all currently registered connections for shutdown.
func (r *router) snapshotConns() []*relayConn {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*relayConn, 0, len(r.conns))
	for _, c := range r.conns {
		out = append(out, c)
	}
	return out
}
