package abuse

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/zed378/zedhub/internal/release"
)

// TestAB23_ReleaseVerifierHarness exercises the test-only verifier boundary.
// It does not test an updater, installation flow, cosign bundle, or runtime product.
func TestAB23_ReleaseVerifierHarness(t *testing.T) {
	trustedPublic, trustedPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("synthetic AB-23 release artifact")
	signature, err := release.SignEd25519(artifact, trustedPrivate)
	if err != nil {
		t.Fatal(err)
	}

	verifier := release.Ed25519Verifier{PublicKey: trustedPublic}
	cases := []struct {
		name      string
		artifact  io.Reader
		signature []byte
		publicKey ed25519.PublicKey
		wantErr   error
	}{
		{name: "unsigned", artifact: bytes.NewReader(artifact), publicKey: trustedPublic, wantErr: release.ErrInvalidSignature},
		{name: "tampered", artifact: bytes.NewReader([]byte("tampered AB-23 release artifact")), signature: signature, publicKey: trustedPublic, wantErr: release.ErrInvalidSignature},
		{name: "wrong-key", artifact: bytes.NewReader(artifact), signature: signature, publicKey: otherPublic, wantErr: release.ErrInvalidSignature},
		{name: "oversized", artifact: io.LimitReader(zeroReader{}, (64<<20)+1), publicKey: trustedPublic, wantErr: release.ErrArtifactTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidateVerifier := verifier
			candidateVerifier.PublicKey = tc.publicKey
			err := candidateVerifier.Verify(context.Background(), tc.artifact, tc.signature)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// zeroReader supplies oversized synthetic input without allocating 64 MiB.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
