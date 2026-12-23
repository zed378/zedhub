// Package relayissue issues controller-signed relay admission tokens from
// current store eligibility and signing-key metadata (P2-04 sections 5.3, 9.4,
// 13.1, 13.5, 14.1, 14.2, 15, ADR-136, ADR-164, ADR-168).
package relayissue

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	// maxSigningKeyPages bounds signing-key metadata pagination per call so a
	// misbehaving store cursor cannot loop unboundedly (Hard rule 9).
	maxSigningKeyPages = 64
	// maxAcquireAttempts bounds retries if concurrent key rotation invalidates
	// a key while it is being loaded from disk.
	maxAcquireAttempts = 3
)

// Fixed sentinel errors returned by Issuer. They never include peer IDs,
// relay IDs, tokens, key IDs, or underlying driver/filesystem text (AB-21).
var (
	ErrInvalidConfig  = errors.New("relayissue: invalid issuer configuration")
	ErrInvalidRequest = errors.New("relayissue: invalid relay token request")
	ErrClosed         = errors.New("relayissue: issuer is closed")
	ErrStore          = errors.New("relayissue: store operation failed")
	ErrKeyLoad        = errors.New("relayissue: signing key load failed")
	ErrKeyMismatch    = errors.New("relayissue: signing key metadata mismatch")
	ErrSign           = errors.New("relayissue: token signing failed")
	ErrRandom         = errors.New("relayissue: random source failed")
	ErrClock          = errors.New("relayissue: invalid clock time")
)

// Store is the narrow persistence boundary required to issue relay tokens.
// GetNode supplies the authenticated source node's stored Ed25519 machine
// public key because RelayTokenEligibility does not include it (ADR-176).
type Store interface {
	GetActiveRelay(ctx context.Context, relayID store.ID) (*store.Relay, error)
	GetNode(ctx context.Context, networkID, nodeID store.ID) (*store.NodeRecord, error)
	ListRelaySigningKeys(ctx context.Context, req store.PageRequest) (*store.Page[store.RelaySigningKey], error)
	LookupRelayTokenEligibility(ctx context.Context, networkID, sourceNodeID, destNodeID store.ID, nowUnix int64) (*store.RelayTokenEligibility, error)
}

// KeyLoader loads a relay signing private key by its 8-byte key_id (relaykey.Dir on Linux).
type KeyLoader interface {
	Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error)
}

// Config configures an Issuer. Now defaults to time.Now and Rand defaults to crypto/rand.Reader.
type Config struct {
	Store        Store
	Keys         KeyLoader
	ControllerID string
	Now          func() time.Time
	Rand         io.Reader
}

type cachedKey struct {
	id     [relaykey.KeyIDSize]byte
	pubKey [relaykey.PublicKeySize]byte
	key    relaykey.Key
	// refs and stale are guarded by Issuer.mu. Zero runs only when refs == 0
	// and stale == true so Close and key replacement never race with Sign.
	refs  int64
	stale bool
}

// Issuer validates relay token requests against current store state and signs
// eligible directed peer tokens with the active Ed25519 signing key.
// It is safe for concurrent use and starts no goroutines.
type Issuer struct {
	store        Store
	keys         KeyLoader
	controllerID string
	now          func() time.Time
	rand         io.Reader

	mu     sync.Mutex
	closed bool
	keyGen uint64
	cached *cachedKey
}

// New constructs an Issuer after validating its dependencies and controller ID.
func New(cfg Config) (*Issuer, error) {
	if cfg.Store == nil || cfg.Keys == nil {
		return nil, ErrInvalidConfig
	}
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, relaytoken.MaxControllerIDBytes); err != nil {
		return nil, ErrInvalidConfig
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rng := cfg.Rand
	if rng == nil {
		rng = rand.Reader
	}
	return &Issuer{
		store:        cfg.Store,
		keys:         cfg.Keys,
		controllerID: cfg.ControllerID,
		now:          nowFn,
		rand:         rng,
	}, nil
}

// CheckKeys loads the active and every pending signing key and compares each
// with its metadata, so a controller refuses to start with a missing or unsafe
// key file (P2-04 section 14.1). It succeeds when no key exists yet.
func (i *Issuer) CheckKeys(ctx context.Context) error {
	now := i.now().UTC().Unix()
	keys, err := i.loadSigningKeyMetadata(ctx)
	if err != nil {
		return err
	}
	sel := relaykey.Select(keys, now)
	for _, k := range keys {
		pending := k.ActivateAt > now && k.RetiredAt == nil && k.CompromisedAt == nil
		if !pending && (!sel.HasActive || k.KeyID != sel.SigningKeyID) {
			continue
		}
		meta, err := findAndValidateKeyMeta(keys, k.KeyID)
		if err != nil {
			return err
		}
		loaded, err := i.keys.Load(k.KeyID)
		if err != nil {
			return ErrKeyLoad
		}
		ok := keyMatchesMeta(loaded, meta)
		loaded.Zero()
		if !ok {
			return ErrKeyMismatch
		}
	}
	return nil
}

// Close marks the issuer closed and zeroes the cached signing key immediately
// (or as soon as the last in-flight issuance completes). Close is idempotent.
func (i *Issuer) Close() {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.closed = true
	toZero, doZero := i.evictLocked()
	i.mu.Unlock()
	if doZero {
		toZero.Zero()
	}
}

// IssueRelayTokens returns one result per requested peer in request order.
// Ineligible peers, self, cross-network peers, expired keys, short leases,
// inactive/unknown relays, and missing active signing keys all produce the
// same empty token shape (AB-12, AB-15). Only real store, key, randomness,
// clock, or request errors return an error, with no tokens returned.
func (i *Issuer) IssueRelayTokens(
	ctx context.Context,
	networkID, sourceNodeID store.ID,
	leaseExpiresUnix int64,
	req *controlv1.RelayTokenRequest,
) (*controlv1.RelayTokenResponse, error) {
	if i == nil || ctx == nil || networkID.IsZero() || sourceNodeID.IsZero() {
		return nil, ErrInvalidRequest
	}
	if err := controlproto.ValidateRelayTokenRequest(req); err != nil {
		return nil, ErrInvalidRequest
	}
	relayID, err := store.ParseID(req.RelayId)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	if i.isClosed() {
		return nil, ErrClosed
	}

	now := i.now().UTC().Unix()
	if now <= 0 || now > math.MaxInt64-relaytoken.MaxTokenTTLSeconds {
		return nil, ErrClock
	}
	expiresAt := now + relaytoken.MaxTokenTTLSeconds

	relay, err := i.store.GetActiveRelay(ctx, relayID)
	if errors.Is(err, store.ErrNotFound) {
		return emptyResponse(req), nil
	}
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if relay == nil || !relay.Enabled || relay.RemovedAt != nil || relay.RelayID != relayID {
		return nil, ErrStore
	}

	// Load the authenticated source node's stored Ed25519 machine key (ADR-176).
	srcNode, err := i.store.GetNode(ctx, networkID, sourceNodeID)
	if errors.Is(err, store.ErrNotFound) {
		return emptyResponse(req), nil
	}
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if srcNode == nil || srcNode.Node.NetworkID != networkID || srcNode.Node.NodeID != sourceNodeID {
		return nil, ErrStore
	}
	if srcNode.Node.State != store.NodeStateActive {
		return emptyResponse(req), nil
	}
	if srcNode.Node.MachinePubKey == ([relaytoken.PublicKeySize]byte{}) {
		return nil, ErrStore
	}
	srcMachinePubKey := srcNode.Node.MachinePubKey

	// Read signing-key metadata on every call so retired or compromised keys
	// stop signing at once (P2-04 section 14.2).
	entry, err := i.acquireKey(ctx, now)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return emptyResponse(req), nil
	}
	defer i.releaseKey(entry)

	results := make([]*controlv1.RelayTokenResult, len(req.DestNodeIds))
	netIDStr := networkID.String()
	srcIDStr := sourceNodeID.String()

	for idx, destStr := range req.DestNodeIds {
		res := &controlv1.RelayTokenResult{DestNodeId: destStr}
		results[idx] = res

		destID, err := store.ParseID(destStr)
		if err != nil {
			clearMinted(results)
			return nil, ErrInvalidRequest
		}

		el, err := i.store.LookupRelayTokenEligibility(ctx, networkID, sourceNodeID, destID, now)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			clearMinted(results)
			return nil, mapStoreErr(err)
		}
		if el == nil || el.NetworkID != networkID || el.SourceNodeID != sourceNodeID || el.DestNodeID != destID {
			clearMinted(results)
			return nil, ErrStore
		}
		if destID == sourceNodeID {
			continue
		}

		// P2-04 section 13.1 requires session_max >= expires_at; refuse when any bound falls below expires_at.
		sessionMax, ok := computeSessionMax(now, expiresAt, leaseExpiresUnix, el.SourceKeyExpires, el.DestKeyExpires)
		if !ok {
			continue
		}

		closed, stale := i.keyState(entry)
		if closed {
			clearMinted(results)
			return nil, ErrClosed
		}
		if stale {
			continue
		}

		var tokenID [relaytoken.TokenIDSize]byte
		if _, err := io.ReadFull(i.rand, tokenID[:]); err != nil {
			clear(tokenID[:])
			clearMinted(results)
			return nil, ErrRandom
		}

		claims := relaytoken.Claims{
			Version:             relaytoken.Version,
			KeyID:               entry.id,
			TokenID:             tokenID,
			ControllerID:        i.controllerID,
			RelayID:             req.RelayId,
			NetworkID:           netIDStr,
			SourceNodeID:        srcIDStr,
			SourceMachinePubKey: srcMachinePubKey,
			SourceNodePubKey:    el.SourceNodePubKey,
			DestNodeID:          destStr,
			DestNodePubKey:      el.DestNodePubKey,
			TransportScope:      relaytoken.TransportScopeTCPTLS, // ADR-168: TCP/TLS only in Phase 2.
			IssuedAt:            now,
			NotBefore:           now,
			ExpiresAt:           expiresAt,
			SessionMax:          sessionMax,
		}
		clear(tokenID[:])

		tok, err := entry.key.Sign(claims)
		if err != nil {
			clearMinted(results)
			return nil, ErrSign
		}
		wire, ok := tok.Bytes()
		tok.Zero()
		if !ok {
			clearMinted(results)
			return nil, ErrSign
		}
		res.Token = wire
	}

	return &controlv1.RelayTokenResponse{
		RequestId: req.RequestId,
		RelayId:   req.RelayId,
		Results:   results,
	}, nil
}

func (i *Issuer) acquireKey(ctx context.Context, now int64) (*cachedKey, error) {
	for attempt := 0; attempt < maxAcquireAttempts; attempt++ {
		keys, err := i.loadSigningKeyMetadata(ctx)
		if err != nil {
			return nil, err
		}
		sel := relaykey.Select(keys, now)
		if !sel.HasActive {
			i.evictCachedKey()
			return nil, nil
		}
		meta, err := findAndValidateKeyMeta(keys, sel.SigningKeyID)
		if err != nil {
			i.evictCachedKey()
			return nil, err
		}

		var entry *cachedKey
		var toZero relaykey.Key
		var doZero bool
		var gen uint64
		var mismatch bool

		i.mu.Lock()
		if i.closed {
			i.mu.Unlock()
			return nil, ErrClosed
		}
		if i.cached != nil && i.cached.id != sel.SigningKeyID {
			toZero, doZero = i.evictLocked()
		}
		if i.cached != nil && i.cached.id == sel.SigningKeyID {
			if i.cached.pubKey != meta.PublicKey || !keyMatchesMeta(i.cached.key, meta) {
				toZero, doZero = i.evictLocked()
				mismatch = true
			} else {
				i.cached.refs++
				entry = i.cached
			}
		}
		gen = i.keyGen
		i.mu.Unlock()

		if doZero {
			toZero.Zero()
		}
		if mismatch {
			return nil, ErrKeyMismatch
		}
		if entry != nil {
			return entry, nil
		}

		// Load outside i.mu so filesystem latency does not block Close or other callers.
		loaded, err := i.keys.Load(sel.SigningKeyID)
		if err != nil {
			if errors.Is(err, relaykey.ErrKeyIDMismatch) {
				return nil, ErrKeyMismatch
			}
			return nil, ErrKeyLoad
		}
		if !keyMatchesMeta(loaded, meta) {
			loaded.Zero()
			return nil, ErrKeyMismatch
		}

		i.mu.Lock()
		if i.closed {
			i.mu.Unlock()
			loaded.Zero()
			return nil, ErrClosed
		}
		if i.cached != nil && i.cached.id == sel.SigningKeyID {
			if i.cached.pubKey != meta.PublicKey || !keyMatchesMeta(i.cached.key, meta) {
				toZero, doZero = i.evictLocked()
				i.mu.Unlock()
				if doZero {
					toZero.Zero()
				}
				loaded.Zero()
				return nil, ErrKeyMismatch
			}
			i.cached.refs++
			entry = i.cached
			i.mu.Unlock()
			loaded.Zero()
			return entry, nil
		}
		if i.keyGen != gen {
			// Selection or cache changed while loading; discard and re-read metadata.
			i.mu.Unlock()
			loaded.Zero()
			continue
		}
		entry = &cachedKey{
			id:     sel.SigningKeyID,
			pubKey: meta.PublicKey,
			key:    loaded,
			refs:   1,
		}
		i.cached = entry
		i.mu.Unlock()
		return entry, nil
	}
	return nil, ErrKeyLoad
}

func (i *Issuer) loadSigningKeyMetadata(ctx context.Context) ([]store.RelaySigningKey, error) {
	var all []store.RelaySigningKey
	cursor := ""
	seenCursors := make(map[string]struct{})

	for pageNum := 0; pageNum < maxSigningKeyPages; pageNum++ {
		page, err := i.store.ListRelaySigningKeys(ctx, store.PageRequest{
			Limit:  store.MaxPageLimit,
			Cursor: cursor,
		})
		if err != nil {
			return nil, mapStoreErr(err)
		}
		if page == nil {
			return nil, ErrStore
		}
		all = append(all, page.Items...)
		if page.NextCursor == "" {
			return all, nil
		}
		if len(page.Items) == 0 {
			return nil, ErrStore
		}
		if _, dup := seenCursors[page.NextCursor]; dup {
			return nil, ErrStore
		}
		seenCursors[page.NextCursor] = struct{}{}
		cursor = page.NextCursor
	}
	return nil, ErrStore
}

func (i *Issuer) evictCachedKey() {
	i.mu.Lock()
	toZero, doZero := i.evictLocked()
	i.mu.Unlock()
	if doZero {
		toZero.Zero()
	}
}

func (i *Issuer) evictLocked() (relaykey.Key, bool) {
	i.keyGen++
	if i.cached == nil {
		return relaykey.Key{}, false
	}
	old := i.cached
	i.cached = nil
	old.stale = true
	if old.refs == 0 {
		toZero := old.key
		old.key = relaykey.Key{}
		return toZero, true
	}
	return relaykey.Key{}, false
}

func (i *Issuer) releaseKey(entry *cachedKey) {
	if entry == nil {
		return
	}
	var toZero relaykey.Key
	var doZero bool
	i.mu.Lock()
	entry.refs--
	if entry.refs == 0 && entry.stale {
		toZero = entry.key
		entry.key = relaykey.Key{}
		doZero = true
	}
	i.mu.Unlock()
	if doZero {
		toZero.Zero()
	}
}

func (i *Issuer) isClosed() bool {
	i.mu.Lock()
	closed := i.closed
	i.mu.Unlock()
	return closed
}

func (i *Issuer) keyState(entry *cachedKey) (closed, stale bool) {
	i.mu.Lock()
	closed = i.closed
	stale = entry.stale
	i.mu.Unlock()
	return closed, stale
}

func findAndValidateKeyMeta(keys []store.RelaySigningKey, id [relaykey.KeyIDSize]byte) (store.RelaySigningKey, error) {
	var found store.RelaySigningKey
	var seen bool
	for _, k := range keys {
		if k.KeyID != id {
			continue
		}
		if k.PublicKey == ([relaykey.PublicKeySize]byte{}) || relaytoken.KeyID(k.PublicKey) != k.KeyID {
			return store.RelaySigningKey{}, ErrKeyMismatch
		}
		if seen && found.PublicKey != k.PublicKey {
			return store.RelaySigningKey{}, ErrKeyMismatch
		}
		found = k
		seen = true
	}
	if !seen {
		return store.RelaySigningKey{}, ErrKeyMismatch
	}
	return found, nil
}

func keyMatchesMeta(k relaykey.Key, meta store.RelaySigningKey) bool {
	if meta.KeyID == ([relaykey.KeyIDSize]byte{}) || meta.PublicKey == ([relaykey.PublicKeySize]byte{}) {
		return false
	}
	id, ok := k.KeyID()
	if !ok || id != meta.KeyID {
		return false
	}
	pub, ok := k.PublicKey()
	if !ok || pub != meta.PublicKey {
		return false
	}
	return true
}

func computeSessionMax(issuedAt, expiresAt, leaseExpiresUnix, srcKeyExpires, dstKeyExpires int64) (int64, bool) {
	const margin = store.RelayKeyExpiryMarginSeconds
	if srcKeyExpires < margin || dstKeyExpires < margin {
		return 0, false
	}
	srcLimit := srcKeyExpires - margin
	dstLimit := dstKeyExpires - margin
	dayCap := int64(math.MaxInt64)
	if issuedAt <= math.MaxInt64-relaytoken.MaxSessionSeconds {
		dayCap = issuedAt + relaytoken.MaxSessionSeconds
	}
	sessionMax := min(leaseExpiresUnix, srcLimit, dstLimit, dayCap)
	if sessionMax < expiresAt {
		return 0, false
	}
	return sessionMax, true
}

func emptyResponse(req *controlv1.RelayTokenRequest) *controlv1.RelayTokenResponse {
	results := make([]*controlv1.RelayTokenResult, len(req.DestNodeIds))
	for i, destID := range req.DestNodeIds {
		results[i] = &controlv1.RelayTokenResult{DestNodeId: destID}
	}
	return &controlv1.RelayTokenResponse{
		RequestId: req.RequestId,
		RelayId:   req.RelayId,
		Results:   results,
	}
}

func clearMinted(results []*controlv1.RelayTokenResult) {
	for _, r := range results {
		if r != nil && len(r.Token) > 0 {
			clear(r.Token)
			r.Token = nil
		}
	}
}

func mapStoreErr(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return ErrStore
}
