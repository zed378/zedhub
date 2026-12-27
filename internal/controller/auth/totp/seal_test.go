package totp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"golang.org/x/crypto/chacha20poly1305"
)

func syntheticPepper(label string) (pepper.Secret, [pepper.Size]byte) {
	var raw [pepper.Size]byte
	copy(raw[:], label)
	return pepper.FromBytes(raw), raw
}

func TestAB25_SealRoundTrip(t *testing.T) {
	key, _ := syntheticPepper("SYNTH_SEAL_KEY_0123456789ABCDEF")
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	userID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	secret, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}

	s1, err := sealer.Seal(userID, secret)
	if err != nil {
		t.Fatalf("Seal 1: %v", err)
	}
	s2, err := sealer.Seal(userID, secret)
	if err != nil {
		t.Fatalf("Seal 2: %v", err)
	}

	if s1.KeyVersion != CurrentKeyVersion {
		t.Fatalf("KeyVersion = %d, want %d", s1.KeyVersion, CurrentKeyVersion)
	}
	if len(s1.Ciphertext) != SecretSize+chacha20poly1305.Overhead {
		t.Fatalf("Ciphertext length = %d, want %d", len(s1.Ciphertext), SecretSize+chacha20poly1305.Overhead)
	}
	if s1.Nonce == s2.Nonce {
		t.Fatalf("two seals reused the same nonce")
	}
	if bytes.Equal(s1.Ciphertext, s2.Ciphertext) {
		t.Fatalf("two seals produced identical ciphertext")
	}

	opened, err := sealer.Open(userID, s1)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if opened.Base32() != secret.Base32() {
		t.Fatalf("opened secret mismatch")
	}
}

func TestAB25_SealRejectsTampering(t *testing.T) {
	key, _ := syntheticPepper("SYNTH_SEAL_KEY_0123456789ABCDEF")
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	userID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	secret, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}

	sealed, err := sealer.Seal(userID, secret)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	for i := range sealed.Ciphertext {
		tampered := sealed
		tampered.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
		tampered.Ciphertext[i] ^= 0x01
		if _, err := sealer.Open(userID, tampered); !errors.Is(err, ErrUnsealable) {
			t.Fatalf("ciphertext byte %d flip: err = %v, want ErrUnsealable", i, err)
		}
	}

	for i := range sealed.Nonce {
		tampered := sealed
		tampered.Nonce[i] ^= 0x01
		if _, err := sealer.Open(userID, tampered); !errors.Is(err, ErrUnsealable) {
			t.Fatalf("nonce byte %d flip: err = %v, want ErrUnsealable", i, err)
		}
	}
}

func TestAB25_SealRejectsOtherUser(t *testing.T) {
	key, _ := syntheticPepper("SYNTH_SEAL_KEY_0123456789ABCDEF")
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	userA, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	userB, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	secret, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}

	sealed, err := sealer.Seal(userA, secret)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := sealer.Open(userB, sealed); !errors.Is(err, ErrUnsealable) {
		t.Fatalf("Open for another user: err = %v, want ErrUnsealable", err)
	}
}

func TestAB25_SealRejectsOtherKey(t *testing.T) {
	keyA, _ := syntheticPepper("SYNTH_SEAL_KEY_A_0123456789ABCD")
	keyB, _ := syntheticPepper("SYNTH_SEAL_KEY_B_0123456789ABCD")
	sealerA, err := NewSealer(keyA)
	if err != nil {
		t.Fatalf("NewSealer A: %v", err)
	}
	sealerB, err := NewSealer(keyB)
	if err != nil {
		t.Fatalf("NewSealer B: %v", err)
	}
	userID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	secret, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}

	sealed, err := sealerA.Seal(userID, secret)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := sealerB.Open(userID, sealed); !errors.Is(err, ErrUnsealable) {
		t.Fatalf("Open with another key: err = %v, want ErrUnsealable", err)
	}
}

func TestAB25_SealRejectsBadMetadata(t *testing.T) {
	key, _ := syntheticPepper("SYNTH_SEAL_KEY_0123456789ABCDEF")
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	userID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	secret, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	sealed, err := sealer.Seal(userID, secret)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	for _, version := range []int64{-1, 0, 2, 99} {
		bad := sealed
		bad.KeyVersion = version
		if _, err := sealer.Open(userID, bad); !errors.Is(err, ErrUnsealable) {
			t.Fatalf("KeyVersion %d: err = %v, want ErrUnsealable", version, err)
		}
	}

	badLengths := [][]byte{
		nil,
		{},
		sealed.Ciphertext[:len(sealed.Ciphertext)-1],
		append(append([]byte(nil), sealed.Ciphertext...), 0x00),
	}
	for i, ct := range badLengths {
		bad := sealed
		bad.Ciphertext = ct
		if _, err := sealer.Open(userID, bad); !errors.Is(err, ErrUnsealable) {
			t.Fatalf("bad length case %d (len=%d): err = %v, want ErrUnsealable", i, len(ct), err)
		}
	}
}

func TestAB25_SealInvalidInputs(t *testing.T) {
	if _, err := NewSealer(pepper.Secret{}); !errors.Is(err, ErrInvalidSealerKey) {
		t.Fatalf("NewSealer(zero): err = %v, want ErrInvalidSealerKey", err)
	}

	key, _ := syntheticPepper("SYNTH_SEAL_KEY_0123456789ABCDEF")
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	userID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	if _, err := sealer.Seal(userID, Secret{}); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("Seal(zero secret): err = %v, want ErrInvalidSecret", err)
	}

	var nilSealer *Sealer
	if _, err := nilSealer.Seal(userID, Secret{}); !errors.Is(err, ErrInvalidSealerKey) {
		t.Fatalf("nilSealer.Seal: err = %v, want ErrInvalidSealerKey", err)
	}
	if _, err := nilSealer.Open(userID, store.SealedSecret{}); !errors.Is(err, ErrUnsealable) {
		t.Fatalf("nilSealer.Open: err = %v, want ErrUnsealable", err)
	}
	if _, err := (&Sealer{}).Open(userID, store.SealedSecret{}); !errors.Is(err, ErrUnsealable) {
		t.Fatalf("zeroSealer.Open: err = %v, want ErrUnsealable", err)
	}
}

func TestAB21_SealerRedaction(t *testing.T) {
	key, raw := syntheticPepper("SYNTH_SEAL_KEY_0123456789ABCDEF")
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	hexLower := hex.EncodeToString(raw[:])
	hexUpper := strings.ToUpper(hexLower)

	type wrapper struct {
		s *Sealer
	}
	w := wrapper{s: sealer}

	var textBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("sealer test", "sealer", sealer)
	var jsonBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("sealer test", "sealer", sealer)

	outputs := []string{
		fmt.Sprintf("%v", sealer),
		fmt.Sprintf("%+v", sealer),
		fmt.Sprintf("%#v", sealer),
		fmt.Sprintf("%s", sealer),
		fmt.Sprintf("%x", sealer),
		fmt.Sprintf("%+v", *sealer),
		fmt.Sprintf("%+v", w),
		fmt.Sprintf("%#v", w),
		textBuf.String(),
		jsonBuf.String(),
		ErrUnsealable.Error(),
	}

	hidden := []string{"SYNTH_SEAL", hexLower, hexUpper}
	for _, out := range outputs {
		for _, leak := range hidden {
			if strings.Contains(out, leak) {
				t.Fatalf("sealing key leaked (%q) in output %q", leak, out)
			}
		}
	}
}
