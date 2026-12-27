package totp

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// CurrentKeyVersion is the sealed-secret format version written by Sealer (initial value).
	CurrentKeyVersion = int64(1)

	sealDomain           = "zedhub totp secret v1"
	sealedCiphertextSize = SecretSize + chacha20poly1305.Overhead
)

var (
	// ErrUnsealable is returned for any unknown key version, wrong length, or failed authentication.
	ErrUnsealable = errors.New("totp secret cannot be unsealed")
	// ErrInvalidSealerKey is returned when NewSealer or Seal receives an uninitialised or invalid key.
	ErrInvalidSealerKey = errors.New("invalid totp sealing key")
	// ErrInvalidSecret is returned when Seal receives an uninitialised TOTP secret.
	ErrInvalidSecret = errors.New("invalid totp secret")
)

// Sealer encrypts and decrypts TOTP secrets with XChaCha20-Poly1305 (ADR-195).
// The AEAD is held behind two pointer levels so fmt cannot expose key material (AB-21).
type Sealer struct {
	aead **cipher.AEAD
}

// NewSealer constructs a Sealer using the 32-byte sealing key from key.
func NewSealer(key pepper.Secret) (*Sealer, error) {
	raw, ok := key.Bytes()
	if !ok {
		return nil, ErrInvalidSealerKey
	}
	aead, err := chacha20poly1305.NewX(raw[:])
	clear(raw[:])
	if err != nil {
		return nil, ErrInvalidSealerKey
	}
	box := &aead
	return &Sealer{aead: &box}, nil
}

func (s *Sealer) getAEAD() (cipher.AEAD, bool) {
	if s == nil || s.aead == nil || *s.aead == nil {
		return nil, false
	}
	return **s.aead, true
}

// String redacts the sealer from ordinary formatting (AB-21).
func (*Sealer) String() string { return "[REDACTED]" }

// GoString redacts the sealer from Go-syntax formatting (AB-21).
func (*Sealer) GoString() string { return "[REDACTED]" }

// Format redacts the sealer for every fmt format verb (AB-21).
func (*Sealer) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[REDACTED]")
}

// LogValue redacts the sealer when passed to slog (AB-21).
func (*Sealer) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Seal encrypts secret for userID using a fresh random 24-byte nonce and
// binds the ciphertext to the domain label and userID as associated data.
func (s *Sealer) Seal(userID store.ID, secret Secret) (store.SealedSecret, error) {
	aead, ok := s.getAEAD()
	if !ok {
		return store.SealedSecret{}, ErrInvalidSealerKey
	}
	raw, ok := secret.bytes()
	if !ok {
		return store.SealedSecret{}, ErrInvalidSecret
	}
	defer clear(raw[:])

	var nonce [chacha20poly1305.NonceSizeX]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return store.SealedSecret{}, fmt.Errorf("generate totp seal nonce: %w", err)
	}

	aad := sealAAD(userID)
	ct := aead.Seal(nil, nonce[:], raw[:], aad)
	return store.SealedSecret{
		KeyVersion: CurrentKeyVersion,
		Nonce:      nonce,
		Ciphertext: ct,
	}, nil
}

// Open decrypts sealed for userID. Unknown key versions, wrong lengths, and
// authentication failures all return ErrUnsealable.
func (s *Sealer) Open(userID store.ID, sealed store.SealedSecret) (Secret, error) {
	aead, ok := s.getAEAD()
	if !ok {
		return Secret{}, ErrUnsealable
	}
	if sealed.KeyVersion != CurrentKeyVersion {
		return Secret{}, ErrUnsealable
	}
	if len(sealed.Ciphertext) != sealedCiphertextSize {
		return Secret{}, ErrUnsealable
	}

	aad := sealAAD(userID)
	plain, err := aead.Open(nil, sealed.Nonce[:], sealed.Ciphertext, aad)
	if err != nil || len(plain) != SecretSize {
		return Secret{}, ErrUnsealable
	}

	var raw [SecretSize]byte
	copy(raw[:], plain)
	clear(plain)
	secret := fromBytes(raw)
	clear(raw[:])
	return secret, nil
}

// sealAAD binds each sealed secret to its owning user so a copied row fails authentication.
func sealAAD(userID store.ID) []byte {
	aad := make([]byte, len(sealDomain)+len(userID))
	copy(aad, sealDomain)
	copy(aad[len(sealDomain):], userID[:])
	return aad
}
