// Package identity manages the relay host's local Ed25519 identity key with
// root-only custody checks on Linux, redacted secret storage, and signing
// restricted strictly to the relay state feed challenge transcript (ADR-166,
// P2-04 sections 13.8 and 14.1, AB-21).
package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/relayproto"
)

const (
	// SeedSize is the exact byte length of the persisted Ed25519 identity seed file.
	SeedSize = ed25519.SeedSize
	// PublicKeySize is the byte length of the Ed25519 public identity key.
	PublicKeySize = ed25519.PublicKeySize
	// FileName is the identity seed filename inside the root-owned 0700 directory.
	FileName = "identity.key"

	redactedText = "[REDACTED]"
)

var (
	// ErrUnsupportedPlatform is returned when identity custody runs on non-Linux hosts.
	ErrUnsupportedPlatform = errors.New("relay identity custody is supported only on Linux")
	// ErrInvalidConfig reports an empty, relative-escape, or unsafe identity directory path.
	ErrInvalidConfig = errors.New("invalid relay identity directory configuration")
	// ErrInvalidCustody reports a damaged, wrong-size, linked, or unsafe identity file or directory.
	ErrInvalidCustody = errors.New("relay identity file or directory is damaged or has unsafe permissions")
	// ErrUninitialized reports signing attempted on a zero or zeroed Identity.
	ErrUninitialized = errors.New("relay identity key is not initialized")
)

// Identity holds a relay's Ed25519 private seed behind two pointer levels so
// fmt, slog, and reflection cannot expose secret bytes even through unexported
// fields (AB-21, matching internal/controller/pepper).
type Identity struct {
	seed **[SeedSize]byte
	pub  [PublicKeySize]byte
}

func fromSeed(seed [SeedSize]byte) (Identity, error) {
	priv := ed25519.NewKeyFromSeed(seed[:])
	defer clear(priv)
	var pub [PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])

	copied := new([SeedSize]byte)
	*copied = seed
	return Identity{
		seed: &copied,
		pub:  pub,
	}, nil
}

func loadFromBytes(raw []byte) (Identity, error) {
	if len(raw) != SeedSize {
		return Identity{}, ErrInvalidCustody
	}
	var seed [SeedSize]byte
	copy(seed[:], raw)
	defer clear(seed[:])
	return fromSeed(seed)
}

// PublicKey returns a copy of the relay's Ed25519 public key.
func (id Identity) PublicKey() [PublicKeySize]byte {
	return id.pub
}

// PublicKeyBase64 returns the relay public key in unpadded base64url for the
// administrator (ADR-166, admin relay add --identity-key).
func (id Identity) PublicKeyBase64() string {
	return base64.RawURLEncoding.EncodeToString(id.pub[:])
}

// Sign signs only the canonical zedhub.relay.v1/relay-challenge/v1 transcript;
// arbitrary byte signing is intentionally not exposed.
func (id Identity) Sign(p relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	if id.seed == nil || *id.seed == nil {
		return [relayproto.SignatureSize]byte{}, ErrUninitialized
	}
	priv := ed25519.NewKeyFromSeed((**id.seed)[:])
	defer clear(priv)
	return relayproto.SignChallenge(priv, p)
}

// Zero clears the private seed material held in memory (AB-21).
func (id *Identity) Zero() {
	if id == nil || id.seed == nil || *id.seed == nil {
		return
	}
	clear((**id.seed)[:])
	*id.seed = nil
	id.seed = nil
}

// String redacts the identity from ordinary formatting (AB-21).
func (Identity) String() string { return redactedText }

// GoString redacts the identity from Go-syntax formatting (AB-21).
func (Identity) GoString() string { return redactedText }

// Format redacts the identity for every fmt verb (AB-21).
func (Identity) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue redacts the identity when passed to slog (AB-21).
func (Identity) LogValue() slog.Value { return slog.StringValue(redactedText) }
