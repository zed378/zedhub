// Package keys owns node-local private identities and exposes their public
// counterparts to the rest of the agent.
package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"

	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

const nodeKeyLifetime = 180 * 24 * time.Hour

// ErrUnsupportedStorage reports that this operating system has no approved
// protected-storage implementation yet (SG-10).
var ErrUnsupportedStorage = errors.New("protected key storage is unsupported on this operating system")

// PublicKeys contains only identity material intended for export.
type PublicKeys struct {
	Machine [ed25519.PublicKeySize]byte
	Node    [32]byte
	Disco   [32]byte
}

// Identity retains private key material inside this package. No field is
// exported so ordinary formatting and serialization cannot expose it.
type Identity struct {
	material  **identityMaterial
	public    PublicKeys
	createdAt time.Time
	expiresAt time.Time
}

// AB-21: fmt ignores methods on unexported containing fields. Its invalid-verb
// fallback dereferences one struct pointer, so two levels of indirection keep
// that fallback from recursively printing private byte slices.
type identityMaterial struct {
	machinePrivate ed25519.PrivateKey
	nodePrivate    [32]byte
	discoPrivate   [32]byte
}

// Generate creates the machine, WireGuard node, and disco identities locally.
func Generate() (*Identity, error) {
	public, machine, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("generate machine identity")
	}
	nodePrivate, nodePublic, err := generateX25519()
	if err != nil {
		return nil, errors.New("generate node identity")
	}
	discoPrivate, discoPublic, err := generateX25519()
	if err != nil {
		return nil, errors.New("generate disco identity")
	}
	now := time.Now().UTC()
	material := &identityMaterial{
		machinePrivate: append(ed25519.PrivateKey(nil), machine...),
		nodePrivate:    nodePrivate,
		discoPrivate:   discoPrivate,
	}
	identity := &Identity{
		material:  &material,
		createdAt: now,
		expiresAt: now.Add(nodeKeyLifetime),
	}
	copy(identity.public.Machine[:], public)
	identity.public.Node = nodePublic
	identity.public.Disco = discoPublic
	return identity, nil
}

func generateX25519() ([32]byte, [32]byte, error) {
	var privateBytes, publicBytes [32]byte
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return privateBytes, publicBytes, err
	}
	copy(privateBytes[:], private.Bytes())
	copy(publicBytes[:], private.PublicKey().Bytes())
	if publicBytes == ([32]byte{}) {
		return [32]byte{}, [32]byte{}, errors.New("invalid X25519 public key")
	}
	return privateBytes, publicBytes, nil
}

// PublicKeys returns a copy of the public identity material.
func (i *Identity) PublicKeys() PublicKeys {
	if i == nil {
		return PublicKeys{}
	}
	return i.public
}

// SignChallenge signs a caller-provided challenge without exporting the
// machine private key.
func (i *Identity) SignChallenge(challenge []byte) []byte {
	if i.privateMaterial() == nil || len(i.privateMaterial().machinePrivate) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.Sign(i.privateMaterial().machinePrivate, challenge)
}

// NodeKeyCreatedAt returns the persisted node-key creation timestamp.
func (i *Identity) NodeKeyCreatedAt() time.Time {
	if i == nil {
		return time.Time{}
	}
	return i.createdAt
}

// NodeKeyExpiresAt returns the persisted node-key expiry timestamp.
func (i *Identity) NodeKeyExpiresAt() time.Time {
	if i == nil {
		return time.Time{}
	}
	return i.expiresAt
}

// String prevents private material from entering ordinary diagnostics.
func (i Identity) String() string { return diag.Redacted }

// GoString prevents private material from entering Go-syntax diagnostics.
func (i Identity) GoString() string { return diag.Redacted }

// Format redacts every formatting verb, including byte-oriented verbs.
func (i Identity) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText prevents private material from being serialized as text.
func (i Identity) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue prevents private material from entering structured logs.
func (i Identity) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

func (i *Identity) privateMaterial() *identityMaterial {
	if i == nil || i.material == nil {
		return nil
	}
	return *i.material
}

// AB-21 also redacts the internal holder when formatted inside this package.
func (identityMaterial) String() string                 { return diag.Redacted }
func (identityMaterial) GoString() string               { return diag.Redacted }
func (identityMaterial) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }
func (identityMaterial) MarshalText() ([]byte, error)   { return []byte(diag.Redacted), nil }
func (identityMaterial) LogValue() slog.Value           { return slog.StringValue(diag.Redacted) }
