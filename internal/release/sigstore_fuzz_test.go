package release

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/bundle"
)

func FuzzSigstoreBundle(f *testing.F) {
	trustedRootJSON, err := os.ReadFile(filepath.Join("testdata", "public-good.json"))
	if err != nil {
		f.Fatalf("read testdata trusted root: %v", err)
	}
	bundleJSON, err := os.ReadFile(filepath.Join("testdata", "sigstore.js@2.0.0-provenance.sigstore.json"))
	if err != nil {
		f.Fatalf("read testdata bundle: %v", err)
	}
	digest, err := hex.DecodeString(realTestSHA512Digest)
	if err != nil {
		f.Fatalf("decode testdata digest: %v", err)
	}
	verifier, err := NewSigstoreVerifier(SigstoreConfig{
		TrustedRootJSON: trustedRootJSON,
		Issuer:          realTestIssuer,
		Subject:         realTestSubject,
	})
	if err != nil {
		f.Fatalf("NewSigstoreVerifier: %v", err)
	}

	f.Add(bundleJSON)
	f.Add(bundleJSON[:len(bundleJSON)/2])
	f.Add([]byte(`{}`))
	f.Add([]byte(`{`))
	f.Add([]byte(`null`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, raw []byte) {
		err := verifier.VerifyDigest(context.Background(), "sha512", digest, raw)
		if int64(len(raw)) > maxMetadataSize {
			if !errors.Is(err, ErrMetadataTooLarge) {
				t.Fatalf("expected ErrMetadataTooLarge for len=%d, got %v", len(raw), err)
			}
			return
		}
		if len(raw) == 0 {
			if !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("expected ErrInvalidSignature for empty bundle, got %v", err)
			}
			return
		}
		if err != nil {
			if !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("expected ErrInvalidSignature on rejection, got %v", err)
			}
			return
		}
		var parsed bundle.Bundle
		if uErr := parsed.UnmarshalJSON(raw); uErr != nil {
			t.Fatalf("accepted bundle failed UnmarshalJSON: %v", uErr)
		}
		tampered := append([]byte(nil), digest...)
		tampered[0] ^= 0xff
		if tErr := verifier.VerifyDigest(context.Background(), "sha512", tampered, raw); !errors.Is(tErr, ErrInvalidSignature) {
			t.Fatalf("accepted bundle verified tampered digest: %v", tErr)
		}
	})
}
