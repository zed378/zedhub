package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/relayproto"
)

func FuzzLoadIdentity(f *testing.F) {
	seed := syntheticSeedBytes()
	f.Add(seed[:])
	f.Add([]byte{})
	f.Add(make([]byte, SeedSize-1))
	f.Add(make([]byte, SeedSize+1))
	f.Add(make([]byte, 64))

	params := relayproto.ChallengeTranscriptParams{
		ControllerID:  "controller.test",
		RelayID:       "55555555-5555-4555-8555-555555555555",
		SelectedMajor: 1,
		SelectedMinor: 0,
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		id, err := loadFromBytes(raw)
		if len(raw) != SeedSize {
			if !errors.Is(err, ErrInvalidCustody) {
				t.Fatalf("expected ErrInvalidCustody for len=%d, got %v", len(raw), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("loadFromBytes rejected %d-byte seed: %v", SeedSize, err)
		}
		priv := ed25519.NewKeyFromSeed(raw)
		wantPub := priv.Public().(ed25519.PublicKey)
		gotPub := id.PublicKey()
		if !bytes.Equal(gotPub[:], wantPub) {
			t.Fatal("derived public key mismatch")
		}
		decoded, bErr := base64.RawURLEncoding.DecodeString(id.PublicKeyBase64())
		if bErr != nil || !bytes.Equal(decoded, gotPub[:]) {
			t.Fatalf("PublicKeyBase64 round trip failed: %v", bErr)
		}
		again, rErr := loadFromBytes(raw)
		if rErr != nil || again.PublicKey() != gotPub {
			t.Fatalf("reloading seed produced different key: %v", rErr)
		}
		if id.String() != redactedText || id.GoString() != redactedText {
			t.Fatal("identity formatting did not redact secret")
		}
		id.Zero()
		if _, sErr := id.Sign(params); !errors.Is(sErr, ErrUninitialized) {
			t.Fatalf("zeroed identity signed: %v", sErr)
		}
	})
}
