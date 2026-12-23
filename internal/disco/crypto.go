package disco

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/zed378/zedhub/internal/diag"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Domain separation strings from P2-02 section 12.2 (ADR-172).
	keySalt          = "zedhub.disco.v1/key-salt/v1" // 27 B ASCII
	dirKeyInfoDomain = "zedhub.disco.v1/dir-key/v1"  // 26 B ASCII

	// InfoBytes = len(dirKeyInfoDomain) + 3*(2+36) + 2*32 = 204 bytes.
	InfoBytes = len(dirKeyInfoDomain) + 3*(2+CanonicalUUIDBytes) + 2*PublicKeyBytes
	// AADBytes = HeaderBytes + 3*36 + 32 = 178 bytes.
	AADBytes = HeaderBytes + 3*CanonicalUUIDBytes + PublicKeyBytes
)

// Context binds a directional disco key and its AEAD AAD to one network,
// ordered node pair, and ordered disco public-key pair (P2-02 section 12.2,
// ADR-172).
type Context struct {
	NetworkID           string
	SenderNodeID        string
	ReceiverNodeID      string
	SenderDiscoPubKey   [PublicKeyBytes]byte
	ReceiverDiscoPubKey [PublicKeyBytes]byte
}

// Validate checks canonical UUID syntax, key validity, and distinct endpoints
// so directional keys K_{A->B} and K_{B->A} can never collapse.
func (c Context) Validate() error {
	if !isCanonicalUUID(c.NetworkID) || !isCanonicalUUID(c.SenderNodeID) || !isCanonicalUUID(c.ReceiverNodeID) {
		return ErrMalformed
	}
	if c.SenderNodeID == c.ReceiverNodeID {
		return ErrMalformed
	}
	if err := ValidatePublicKey(c.SenderDiscoPubKey[:]); err != nil {
		return err
	}
	if err := ValidatePublicKey(c.ReceiverDiscoPubKey[:]); err != nil {
		return err
	}
	if c.SenderDiscoPubKey == c.ReceiverDiscoPubKey {
		return ErrInvalidKey
	}
	return nil
}

// Reverse returns the opposite direction context for the same peer pair.
func (c Context) Reverse() Context {
	return Context{
		NetworkID:           c.NetworkID,
		SenderNodeID:        c.ReceiverNodeID,
		ReceiverNodeID:      c.SenderNodeID,
		SenderDiscoPubKey:   c.ReceiverDiscoPubKey,
		ReceiverDiscoPubKey: c.SenderDiscoPubKey,
	}
}

// BuildInfo constructs the exact 204-byte HKDF-SHA256 info string (section 12.2).
func BuildInfo(ctx Context) ([InfoBytes]byte, error) {
	var info [InfoBytes]byte
	if err := ctx.Validate(); err != nil {
		return info, err
	}
	n := copy(info[:], dirKeyInfoDomain)
	binary.BigEndian.PutUint16(info[n:n+2], CanonicalUUIDBytes)
	n += 2
	n += copy(info[n:], ctx.NetworkID)
	binary.BigEndian.PutUint16(info[n:n+2], CanonicalUUIDBytes)
	n += 2
	n += copy(info[n:], ctx.SenderNodeID)
	binary.BigEndian.PutUint16(info[n:n+2], CanonicalUUIDBytes)
	n += 2
	n += copy(info[n:], ctx.ReceiverNodeID)
	n += copy(info[n:], ctx.SenderDiscoPubKey[:])
	copy(info[n:], ctx.ReceiverDiscoPubKey[:])
	return info, nil
}

// BuildAAD constructs the exact 178-byte AEAD associated data (section 12.2).
func BuildAAD(header [HeaderBytes]byte, ctx Context) ([AADBytes]byte, error) {
	var aad [AADBytes]byte
	if err := ctx.Validate(); err != nil {
		return aad, err
	}
	if header[0] != Magic[0] || header[1] != Magic[1] || header[2] != Magic[2] || header[3] != Magic[3] ||
		header[4] != Version || header[5] != Flags {
		return aad, ErrMalformed
	}
	if subtle.ConstantTimeCompare(header[6:HeaderBytes], ctx.SenderDiscoPubKey[:]) != 1 {
		return aad, ErrAuthFailed
	}
	n := copy(aad[:], header[:])
	n += copy(aad[n:], ctx.NetworkID)
	n += copy(aad[n:], ctx.SenderNodeID)
	n += copy(aad[n:], ctx.ReceiverNodeID)
	copy(aad[n:], ctx.ReceiverDiscoPubKey[:])
	return aad, nil
}

// AB-21: fmt ignores methods on unexported containing fields and dereferences
// one pointer level on invalid verbs, so Key holds **keyMaterial.
type keyMaterial struct {
	mu      sync.RWMutex
	raw     [chacha20poly1305.KeySize]byte
	cleared bool
}

func (*keyMaterial) String() string                 { return diag.Redacted }
func (*keyMaterial) GoString() string               { return diag.Redacted }
func (*keyMaterial) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }
func (*keyMaterial) MarshalText() ([]byte, error)   { return []byte(diag.Redacted), nil }
func (*keyMaterial) LogValue() slog.Value           { return slog.StringValue(diag.Redacted) }

// Key is an opaque, redacted handle to a 32-byte directional disco AEAD key.
type Key struct {
	material **keyMaterial
}

func newKey(raw []byte) Key {
	m := &keyMaterial{}
	copy(m.raw[:], raw)
	return Key{material: &m}
}

// IsValid reports whether the key holds live, uncleared key material.
func (k Key) IsValid() bool {
	if k.material == nil || *k.material == nil {
		return false
	}
	m := *k.material
	m.mu.RLock()
	valid := !m.cleared
	m.mu.RUnlock()
	return valid
}

// Clear zeroes the underlying key bytes and marks the key unusable. It is safe
// to call concurrently or multiple times, including on copies of the Key handle.
func (k Key) Clear() {
	if k.material == nil || *k.material == nil {
		return
	}
	m := *k.material
	m.mu.Lock()
	clear(m.raw[:])
	m.cleared = true
	m.mu.Unlock()
}

// String prevents key material from entering ordinary diagnostics (AB-21).
func (Key) String() string { return diag.Redacted }

// GoString prevents key material from entering Go-syntax diagnostics (AB-21).
func (Key) GoString() string { return diag.Redacted }

// Format redacts every formatting verb, including byte-oriented verbs (AB-21).
func (Key) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText prevents key material from being serialized as text (AB-21).
func (Key) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue prevents key material from entering structured logs (AB-21).
func (Key) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// PairKeys holds the directional disco AEAD keys for one authorized peer pair
// together with the ordered local->peer context (P2-02 section 12.2, ADR-172).
type PairKeys struct {
	send    Key
	recv    Key
	sendCtx Context
}

// Send returns the opaque key handle for local -> peer messages.
func (p PairKeys) Send() Key { return p.send }

// Recv returns the opaque key handle for peer -> local messages.
func (p PairKeys) Recv() Key { return p.recv }

// Clear zeroes both directional keys. sendCtx holds only public identifiers and
// remains immutable so concurrent Seal/Open fail closed without a data race.
func (p *PairKeys) Clear() {
	if p == nil {
		return
	}
	p.send.Clear()
	p.recv.Clear()
}

// Seal encrypts p for the peer using a fresh 24-byte CSPRNG nonce.
func (p PairKeys) Seal(msg Plaintext) ([WireBytes]byte, error) {
	return Seal(p.send, p.sendCtx, msg)
}

// SealWithNonce encrypts p for the peer using caller-supplied nonce (tests).
func (p PairKeys) SealWithNonce(msg Plaintext, nonce [NonceBytes]byte) ([WireBytes]byte, error) {
	return SealWithNonce(p.send, p.sendCtx, msg, nonce)
}

// Open authenticates and decrypts a 126-byte wire packet from the peer.
func (p PairKeys) Open(wire []byte) (Plaintext, error) {
	return Open(p.recv, p.sendCtx.Reverse(), wire)
}

// String prevents key material from entering ordinary diagnostics (AB-21).
func (PairKeys) String() string { return diag.Redacted }

// GoString prevents key material from entering Go-syntax diagnostics (AB-21).
func (PairKeys) GoString() string { return diag.Redacted }

// Format redacts every formatting verb, including byte-oriented verbs (AB-21).
func (PairKeys) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText prevents key material from being serialized as text (AB-21).
func (PairKeys) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue prevents key material from entering structured logs (AB-21).
func (PairKeys) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// DeriveKey derives one directional 32-byte XChaCha20-Poly1305 key from a
// 32-byte non-zero X25519 shared secret via HKDF-SHA256 (P2-02 section 12.2).
func DeriveKey(sharedSecret []byte, ctx Context) (Key, error) {
	if len(sharedSecret) != PublicKeyBytes {
		return Key{}, ErrInvalidKey
	}
	var zero [PublicKeyBytes]byte
	if subtle.ConstantTimeCompare(sharedSecret, zero[:]) == 1 {
		return Key{}, ErrInvalidKey
	}
	info, err := BuildInfo(ctx)
	if err != nil {
		return Key{}, err
	}
	derived, err := hkdf.Key(sha256.New, sharedSecret, []byte(keySalt), string(info[:]), chacha20poly1305.KeySize)
	if err != nil {
		return Key{}, ErrInvalidKey
	}
	defer clear(derived)
	return newKey(derived), nil
}

// DerivePairKeys derives both directional keys for a peer pair from the shared
// X25519 secret and the local -> peer context.
func DerivePairKeys(sharedSecret []byte, localToPeer Context) (PairKeys, error) {
	sendKey, err := DeriveKey(sharedSecret, localToPeer)
	if err != nil {
		return PairKeys{}, err
	}
	recvKey, err := DeriveKey(sharedSecret, localToPeer.Reverse())
	if err != nil {
		sendKey.Clear()
		return PairKeys{}, err
	}
	return PairKeys{
		send:    sendKey,
		recv:    recvKey,
		sendCtx: localToPeer,
	}, nil
}

// Seal encrypts msg under key and ctx with a fresh 24-byte CSPRNG nonce.
func Seal(key Key, ctx Context, msg Plaintext) ([WireBytes]byte, error) {
	var nonce [NonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return [WireBytes]byte{}, ErrAuthFailed
	}
	return SealWithNonce(key, ctx, msg, nonce)
}

// SealWithNonce encrypts msg under key and ctx with an explicit 24-byte nonce.
// Production callers should use Seal so every probe carries a fresh random nonce.
func SealWithNonce(key Key, ctx Context, msg Plaintext, nonce [NonceBytes]byte) ([WireBytes]byte, error) {
	var out [WireBytes]byte
	if key.material == nil || *key.material == nil {
		return out, ErrAuthFailed
	}
	header, err := EncodeHeader(ctx.SenderDiscoPubKey)
	if err != nil {
		return out, err
	}
	aad, err := BuildAAD(header, ctx)
	if err != nil {
		return out, err
	}
	plain, err := EncodePlaintext(msg)
	if err != nil {
		return out, err
	}

	m := *key.material
	m.mu.RLock()
	if m.cleared {
		m.mu.RUnlock()
		return out, ErrAuthFailed
	}
	aead, err := chacha20poly1305.NewX(m.raw[:])
	m.mu.RUnlock()
	if err != nil {
		return out, ErrAuthFailed
	}

	copy(out[:HeaderBytes], header[:])
	copy(out[HeaderBytes:HeaderBytes+NonceBytes], nonce[:])
	sealed := aead.Seal(out[HeaderBytes+NonceBytes:HeaderBytes+NonceBytes], nonce[:], plain[:], aad[:])
	if len(sealed) != SealedBytes {
		clear(out[:])
		return [WireBytes]byte{}, ErrAuthFailed
	}
	return out, nil
}

// Open decodes, authenticates, and validates a 126-byte disco wire datagram
// under key and expected sender->receiver ctx.
func Open(key Key, ctx Context, wire []byte) (Plaintext, error) {
	if key.material == nil || *key.material == nil {
		return Plaintext{}, ErrAuthFailed
	}
	env, err := DecodeEnvelope(wire)
	if err != nil {
		return Plaintext{}, err
	}
	if subtle.ConstantTimeCompare(env.SenderDiscoPubKey[:], ctx.SenderDiscoPubKey[:]) != 1 {
		return Plaintext{}, ErrAuthFailed
	}
	var header [HeaderBytes]byte
	copy(header[:], wire[:HeaderBytes])
	aad, err := BuildAAD(header, ctx)
	if err != nil {
		return Plaintext{}, err
	}

	m := *key.material
	m.mu.RLock()
	if m.cleared {
		m.mu.RUnlock()
		return Plaintext{}, ErrAuthFailed
	}
	aead, err := chacha20poly1305.NewX(m.raw[:])
	m.mu.RUnlock()
	if err != nil {
		return Plaintext{}, ErrAuthFailed
	}

	var plain [PlaintextBytes]byte
	defer clear(plain[:])
	opened, err := aead.Open(plain[:0], env.Nonce[:], env.Sealed[:], aad[:])
	if err != nil || len(opened) != PlaintextBytes {
		return Plaintext{}, ErrAuthFailed
	}
	return DecodePlaintext(opened)
}
