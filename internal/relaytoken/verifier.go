package relaytoken

import (
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

const (
	// MaxStateAge is the monotonic staleness limit for verifier state (ADR-166, initial value).
	MaxStateAge = 5 * time.Minute

	// MaxVerificationKeys bounds the relay verification key set (P2-04 section 13.7, initial value).
	MaxVerificationKeys = 4

	// MaxCompromisedKeys bounds the compromised-key list (P2-04 section 13.7, initial value).
	MaxCompromisedKeys = 16

	// MaxBlockEntries bounds the revocation list size (ADR-136, ADR-166, initial value).
	MaxBlockEntries = 4096

	// MaxReplayCacheEntries bounds the shared single-use replay cache (ADR-136, initial value).
	MaxReplayCacheEntries = 65536

	// replayPrunePerCall caps expired-entry cleanup per admission call so worst-case
	// work stays O(replayPrunePerCall * log(MaxReplayCacheEntries)).
	replayPrunePerCall = 64
)

// VerificationKey represents one controller public signing key in the relay state feed.
type VerificationKey struct {
	KeyID       [KeyIDSize]byte
	PublicKey   [PublicKeySize]byte
	HasNotAfter bool
	NotAfter    int64
}

// BlockEntry revokes tokens naming NodeID in NetworkID issued at or before RevokedBefore.
type BlockEntry struct {
	NetworkID     string
	NodeID        string
	RevokedBefore int64
}

// State is the relay verifier snapshot delivered by the controller state feed (ADR-166).
type State struct {
	Revision        uint64
	RelayID         string
	ControllerID    string
	Keys            []VerificationKey
	Blocks          []BlockEntry
	HasGlobalCutoff bool
	GlobalCutoff    int64
	// CompromisedKeys end every open pair admitted under them, whatever its
	// issue time. Keys that left Keys by routine rotation are not listed here.
	CompromisedKeys [][KeyIDSize]byte
}

// Identity binds an authenticated source node to one open relay connection
// (P2-05 section 13.5, ADR-164, ADR-176).
type Identity struct {
	NetworkID           string
	SourceNodeID        string
	SourceMachinePubKey [PublicKeySize]byte
	SourceNodePubKey    [controlproto.WireGuardPublicKeySize]byte
}

// String redacts connection identity from ordinary formatting (AB-21).
func (Identity) String() string { return redactedText }

// GoString redacts connection identity from Go-syntax formatting (AB-21).
func (Identity) GoString() string { return redactedText }

// Format redacts connection identity for every fmt verb (AB-21).
func (Identity) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue redacts connection identity when passed to slog (AB-21).
func (Identity) LogValue() slog.Value { return slog.StringValue(redactedText) }

// Admission describes an accepted directed peer pair bound to a monotonic cutoff.
// TokenID is intentionally omitted to avoid accidental logging (AB-21).
type Admission struct {
	KeyID               [KeyIDSize]byte
	NetworkID           string
	SourceNodeID        string
	SourceMachinePubKey [PublicKeySize]byte
	SourceNodePubKey    [controlproto.WireGuardPublicKeySize]byte
	DestNodeID          string
	DestNodePubKey      [controlproto.WireGuardPublicKeySize]byte
	IssuedAt            int64
	SessionMax          int64
	Deadline            time.Time
}

// Identity returns the source connection identity carried by a.
func (a Admission) Identity() Identity {
	return Identity{
		NetworkID:           a.NetworkID,
		SourceNodeID:        a.SourceNodeID,
		SourceMachinePubKey: a.SourceMachinePubKey,
		SourceNodePubKey:    a.SourceNodePubKey,
	}
}

// String redacts admission metadata from ordinary formatting (AB-21).
func (Admission) String() string { return redactedText }

// GoString redacts admission metadata from Go-syntax formatting (AB-21).
func (Admission) GoString() string { return redactedText }

// Format redacts admission metadata for every fmt verb (AB-21).
func (Admission) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue redacts admission metadata when passed to slog (AB-21).
func (Admission) LogValue() slog.Value { return slog.StringValue(redactedText) }

type nodeKey struct {
	networkID string
	nodeID    string
}

type verifiedState struct {
	revision        uint64
	relayID         string
	controllerID    string
	keys            map[[KeyIDSize]byte]VerificationKey
	blocks          map[nodeKey]int64
	hasGlobalCutoff bool
	globalCutoff    int64
	compromised     map[[KeyIDSize]byte]struct{}
	fetchedAt       time.Time
}

type replayItem struct {
	id          [TokenIDSize]byte
	retainUntil int64
}

// ReplayCache tracks admitted token_id values across connections and transports.
// It never evicts an unexpired entry, refuses new admissions when full, and
// drops expired entries in bounded work per call (P2-04 section 13.4, ADR-136).
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[TokenIDSize]byte]int64
	heap    []replayItem
}

// NewReplayCache returns an empty bounded ReplayCache.
func NewReplayCache() *ReplayCache {
	return &ReplayCache{
		entries: make(map[[TokenIDSize]byte]int64),
	}
}

// Len returns the number of entries currently held in the replay cache.
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return n
}

func (c *ReplayCache) checkAndInsertLocked(id [TokenIDSize]byte, retainUntil, nowWall int64) error {
	if nowWall >= retainUntil {
		return ErrRefused
	}
	c.pruneLocked(nowWall)
	if _, exists := c.entries[id]; exists {
		return ErrRefused
	}
	if len(c.entries) >= MaxReplayCacheEntries {
		return ErrRefused
	}
	c.entries[id] = retainUntil
	c.heap = append(c.heap, replayItem{id: id, retainUntil: retainUntil})
	c.siftUpLocked(len(c.heap) - 1)
	return nil
}

func (c *ReplayCache) pruneLocked(nowWall int64) {
	for pruned := 0; pruned < replayPrunePerCall && len(c.heap) > 0; pruned++ {
		if nowWall < c.heap[0].retainUntil {
			break
		}
		id := c.heap[0].id
		c.popRootLocked()
		delete(c.entries, id)
	}
}

func (c *ReplayCache) siftUpLocked(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if c.heap[parent].retainUntil <= c.heap[i].retainUntil {
			break
		}
		c.heap[parent], c.heap[i] = c.heap[i], c.heap[parent]
		i = parent
	}
}

func (c *ReplayCache) popRootLocked() {
	last := len(c.heap) - 1
	root := c.heap[last]
	c.heap[last] = replayItem{}
	c.heap = c.heap[:last]
	if last == 0 {
		return
	}
	c.heap[0] = root
	c.siftDownLocked(0)
}

func (c *ReplayCache) siftDownLocked(i int) {
	n := len(c.heap)
	for {
		left := 2*i + 1
		if left >= n {
			break
		}
		smallest := left
		if right := left + 1; right < n && c.heap[right].retainUntil < c.heap[left].retainUntil {
			smallest = right
		}
		if c.heap[i].retainUntil <= c.heap[smallest].retainUntil {
			break
		}
		c.heap[i], c.heap[smallest] = c.heap[smallest], c.heap[i]
		i = smallest
	}
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithMonotonicClock overrides the monotonic clock used for state freshness and
// admission deadlines.
func WithMonotonicClock(now func() time.Time) Option {
	return func(v *Verifier) {
		if now != nil {
			v.monoNow = now
		}
	}
}

// WithReplayCache supplies a shared ReplayCache instance (e.g. across transports).
func WithReplayCache(cache *ReplayCache) Option {
	return func(v *Verifier) {
		if cache != nil {
			v.replay = cache
		}
	}
}

// Verifier validates signed relay tokens and enforces replay, freshness, and
// revocation rules for one relay host (P2-04 section 13, ADR-136, ADR-166).
type Verifier struct {
	stateMu sync.Mutex
	state   atomic.Pointer[verifiedState]
	monoNow func() time.Time
	replay  *ReplayCache
}

// NewVerifier creates a Verifier with no initial state (fail closed until SetState succeeds).
func NewVerifier(opts ...Option) *Verifier {
	v := &Verifier{
		monoNow: time.Now,
		replay:  NewReplayCache(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v
}

// SetState validates s completely before replacing the active verifier state
// atomically together with the monotonic fetch time (P2-04 section 13.8, ADR-166).
// An equal revision is accepted so periodic fetches refresh freshness.
func (v *Verifier) SetState(s State) error {
	if s.Revision == 0 {
		return ErrInvalidState
	}
	if err := controlproto.ValidateCanonicalUUID(s.RelayID); err != nil {
		return ErrInvalidState
	}
	if err := controlproto.ValidateOpaqueID(s.ControllerID, 1, MaxControllerIDBytes); err != nil {
		return ErrInvalidState
	}
	if len(s.Keys) > MaxVerificationKeys {
		return ErrInvalidState
	}
	if len(s.Blocks) > MaxBlockEntries {
		return ErrInvalidState
	}
	if s.HasGlobalCutoff && s.GlobalCutoff <= 0 {
		return ErrInvalidState
	}

	keys := make(map[[KeyIDSize]byte]VerificationKey, len(s.Keys))
	for _, k := range s.Keys {
		if k.KeyID != KeyID(k.PublicKey) {
			return ErrInvalidState
		}
		if _, dup := keys[k.KeyID]; dup {
			return ErrInvalidState
		}
		if k.HasNotAfter && k.NotAfter <= 0 {
			return ErrInvalidState
		}
		keys[k.KeyID] = k
	}

	if len(s.CompromisedKeys) > MaxCompromisedKeys {
		return ErrInvalidState
	}
	compromised := make(map[[KeyIDSize]byte]struct{}, len(s.CompromisedKeys))
	for _, id := range s.CompromisedKeys {
		_, dup := compromised[id]
		_, trusted := keys[id]
		if dup || trusted || id == ([KeyIDSize]byte{}) {
			return ErrInvalidState
		}
		compromised[id] = struct{}{}
	}

	blocks := make(map[nodeKey]int64, len(s.Blocks))
	for _, b := range s.Blocks {
		if err := controlproto.ValidateCanonicalUUID(b.NetworkID); err != nil {
			return ErrInvalidState
		}
		if err := controlproto.ValidateCanonicalUUID(b.NodeID); err != nil {
			return ErrInvalidState
		}
		if b.RevokedBefore <= 0 {
			return ErrInvalidState
		}
		nk := nodeKey{networkID: b.NetworkID, nodeID: b.NodeID}
		if prev, ok := blocks[nk]; !ok || b.RevokedBefore > prev {
			blocks[nk] = b.RevokedBefore
		}
	}

	v.stateMu.Lock()
	defer v.stateMu.Unlock()

	if prev := v.state.Load(); prev != nil {
		if s.Revision < prev.revision {
			return ErrInvalidState
		}
		if s.RelayID != prev.relayID || s.ControllerID != prev.controllerID {
			return ErrInvalidState
		}
	}

	next := &verifiedState{
		revision:        s.Revision,
		relayID:         s.RelayID,
		controllerID:    s.ControllerID,
		keys:            keys,
		blocks:          blocks,
		hasGlobalCutoff: s.HasGlobalCutoff,
		globalCutoff:    s.GlobalCutoff,
		compromised:     compromised,
		fetchedAt:       v.monoNow(),
	}
	v.state.Store(next)
	return nil
}

// AdmitWithProof checks wire in the order required by P2-05 section 13.4, runs
// proof with no verifier lock held, re-checks state freshness and revocation,
// and inserts token_id into the shared replay cache atomically only after proof
// succeeds (SC-P205-04, ADR-176). A nil proof callback or a failed proof refuses
// with ErrRefused without consuming token_id.
func (v *Verifier) AdmitWithProof(wire []byte, now time.Time, proof func(Claims) error) (Admission, error) {
	if proof == nil {
		return Admission{}, ErrRefused
	}
	return v.admit(wire, now, proof)
}

// AdmitPair admits an additional directed pair on an already-authenticated
// relay connection without a new proof of possession (P2-05 section 13.5). It
// compares network, source node, machine key, and node key against conn in
// constant shape and refuses any mismatch before consuming token_id.
func (v *Verifier) AdmitPair(wire []byte, now time.Time, conn Identity) (Admission, error) {
	return v.admit(wire, now, func(c Claims) error {
		if !sameIdentity(conn, c) {
			return ErrRefused
		}
		return nil
	})
}

func (v *Verifier) admit(wire []byte, now time.Time, check func(Claims) error) (Admission, error) {
	// 1. Size, format, domain, version, UUIDs, non-zero machine key, src != dst,
	// transport_scope == 1, internal time rules.
	parsed, err := Parse(wire)
	if err != nil {
		return Admission{}, err
	}
	c := parsed.Claims
	nowWall := now.UTC().Unix()

	// 2. Loaded and fresh state (ADR-166: refuse before first fetch or after 5 min monotonic).
	st := v.state.Load()
	if st == nil {
		return Admission{}, ErrRefused
	}
	started := v.monoNow()
	if !stateFresh(st, started) {
		return Admission{}, ErrRefused
	}

	// 3. Key lookup and key expiry (no positive skew grace past not_after, ADR-045).
	key, ok := st.keys[c.KeyID]
	if !ok || (key.HasNotAfter && nowWall >= key.NotAfter) {
		return Admission{}, ErrRefused
	}

	// 4. Raw RFC 8032 Ed25519 signature over exact payload bytes.
	if !ed25519.Verify(ed25519.PublicKey(key.PublicKey[:]), parsed.Payload, parsed.Signature[:]) {
		return Admission{}, ErrRefused
	}

	// 5. Audience and controller binding (transport_scope == 1 already checked in Parse).
	if c.RelayID != st.relayID || c.ControllerID != st.controllerID {
		return Admission{}, ErrRefused
	}

	// 6. Wall-clock skew and hard session_max checks (section 13.3).
	remainingSec, retainUntil, ok := checkAdmissionTimes(c, nowWall)
	if !ok {
		return Admission{}, ErrRefused
	}

	// 7. Revocation and compromised-key check before running proof or touching the replay cache.
	if _, bad := st.compromised[c.KeyID]; bad || isRevoked(st, c.NetworkID, c.SourceNodeID, c.DestNodeID, c.IssuedAt) {
		return Admission{}, ErrRefused
	}

	// 8. Proof of possession (or connection-identity match for PAIR_ADMIT) with no lock held.
	// Any failure returns fixed ErrRefused without consuming token_id (SC-P205-04, AB-21).
	if err := check(c); err != nil {
		return Admission{}, ErrRefused
	}

	// 9. Re-check freshness and state atomically with replay-cache check-and-insert.
	// Freshness is checked unconditionally because time can pass during proof.
	v.replay.mu.Lock()
	defer v.replay.mu.Unlock()

	current := v.state.Load()
	if current == nil {
		return Admission{}, ErrRefused
	}
	monoNow := v.monoNow()
	if !stateFresh(current, monoNow) {
		return Admission{}, ErrRefused
	}
	// remainingSec was measured before the proof, so the cutoff counts from there:
	// a slow proof must not extend the session past session_max.
	deadline := started.Add(time.Duration(remainingSec) * time.Second)
	if !monoNow.Before(deadline) {
		return Admission{}, ErrRefused
	}
	if current != st {
		ck, exists := current.keys[c.KeyID]
		if !exists || ck.PublicKey != key.PublicKey || (ck.HasNotAfter && nowWall >= ck.NotAfter) {
			return Admission{}, ErrRefused
		}
		if c.RelayID != current.relayID || c.ControllerID != current.controllerID {
			return Admission{}, ErrRefused
		}
		if _, bad := current.compromised[c.KeyID]; bad || isRevoked(current, c.NetworkID, c.SourceNodeID, c.DestNodeID, c.IssuedAt) {
			return Admission{}, ErrRefused
		}
	}

	if err := v.replay.checkAndInsertLocked(c.TokenID, retainUntil, nowWall); err != nil {
		return Admission{}, ErrRefused
	}

	return Admission{
		KeyID:               c.KeyID,
		NetworkID:           c.NetworkID,
		SourceNodeID:        c.SourceNodeID,
		SourceMachinePubKey: c.SourceMachinePubKey,
		SourceNodePubKey:    c.SourceNodePubKey,
		DestNodeID:          c.DestNodeID,
		DestNodePubKey:      c.DestNodePubKey,
		IssuedAt:            c.IssuedAt,
		SessionMax:          c.SessionMax,
		Deadline:            deadline,
	}, nil
}

// sameIdentity compares all four source identity fields without short-circuiting
// across fields (P2-05 section 13.5). Valid claims always have a non-zero
// SourceMachinePubKey, so an all-zero conn.SourceMachinePubKey compares unequal.
func sameIdentity(conn Identity, c Claims) bool {
	netMatch := subtle.ConstantTimeCompare([]byte(conn.NetworkID), []byte(c.NetworkID))
	nodeMatch := subtle.ConstantTimeCompare([]byte(conn.SourceNodeID), []byte(c.SourceNodeID))
	machMatch := subtle.ConstantTimeCompare(conn.SourceMachinePubKey[:], c.SourceMachinePubKey[:])
	wgMatch := subtle.ConstantTimeCompare(conn.SourceNodePubKey[:], c.SourceNodePubKey[:])
	return (netMatch & nodeMatch & machMatch & wgMatch) == 1
}

// Revoked reports whether the current state terminates an already-admitted pair.
// It fails closed when no state is loaded, and checks the compromised keys, the
// installation-wide cutoff and the node block entries (sections 13.6, 14.2).
//
// A key that is only absent from State.Keys does not end the pair: routine
// rotation drops keys while pairs admitted under them stay open. A time cutoff
// cannot replace the compromised-key list, because the holder of a stolen key
// chooses the issue time and relays accept the key until their next fetch.
func (v *Verifier) Revoked(adm Admission) bool {
	st := v.state.Load()
	if st == nil {
		return true
	}
	if _, bad := st.compromised[adm.KeyID]; bad {
		return true
	}
	return isRevoked(st, adm.NetworkID, adm.SourceNodeID, adm.DestNodeID, adm.IssuedAt)
}

// KeyCompromised reports whether the key that admitted adm is on the current
// compromised-key list. It only refines the reason of a Revoked result.
func (v *Verifier) KeyCompromised(adm Admission) bool {
	st := v.state.Load()
	if st == nil {
		return false
	}
	_, bad := st.compromised[adm.KeyID]
	return bad
}

// StateFresh reports whether a state is loaded and at most MaxStateAge old, so
// that new admissions are possible at all (ADR-166).
func (v *Verifier) StateFresh() bool {
	st := v.state.Load()
	return st != nil && stateFresh(st, v.monoNow())
}

func stateFresh(st *verifiedState, monoNow time.Time) bool {
	age := monoNow.Sub(st.fetchedAt)
	return age >= 0 && age <= MaxStateAge
}

func checkAdmissionTimes(c Claims, nowWall int64) (remainingSec, retainUntil int64, ok bool) {
	if nowWall <= math.MaxInt64-MaxClockSkewSeconds && nowWall+MaxClockSkewSeconds < c.NotBefore {
		return 0, 0, false
	}
	if nowWall < math.MinInt64+MaxClockSkewSeconds || nowWall-MaxClockSkewSeconds >= c.ExpiresAt {
		return 0, 0, false
	}
	if nowWall >= c.SessionMax {
		return 0, 0, false
	}
	if nowWall <= c.SessionMax-MaxSessionSeconds {
		remainingSec = MaxSessionSeconds
	} else {
		remainingSec = c.SessionMax - nowWall
	}
	if remainingSec <= 0 {
		return 0, 0, false
	}
	if c.ExpiresAt > math.MaxInt64-MaxClockSkewSeconds {
		retainUntil = math.MaxInt64
	} else {
		retainUntil = c.ExpiresAt + MaxClockSkewSeconds
	}
	return remainingSec, retainUntil, true
}

func isRevoked(st *verifiedState, networkID, srcID, dstID string, issuedAt int64) bool {
	if st.hasGlobalCutoff && issuedAt <= st.globalCutoff {
		return true
	}
	if cutoff, ok := st.blocks[nodeKey{networkID: networkID, nodeID: srcID}]; ok && issuedAt <= cutoff {
		return true
	}
	if cutoff, ok := st.blocks[nodeKey{networkID: networkID, nodeID: dstID}]; ok && issuedAt <= cutoff {
		return true
	}
	return false
}
