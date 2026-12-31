package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/zed378/zedhub/internal/release"
)

// VerifyRelease checks policy and verifies bundleBytes over the exact bytes of
// manifestBytes before parsing the manifest (ADR-234, AB-23).
func VerifyRelease(ctx context.Context, manifestBytes, bundleBytes []byte, policy Policy) (Manifest, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
	}
	if err := policy.check(); err != nil {
		return Manifest{}, err
	}
	if len(manifestBytes) == 0 {
		return Manifest{}, fmt.Errorf("%w: empty manifest", ErrInvalidManifest)
	}
	if len(manifestBytes) > MaxManifestBytes {
		return Manifest{}, ErrManifestTooLarge
	}
	if len(bundleBytes) == 0 {
		return Manifest{}, fmt.Errorf("%w: missing sigstore bundle", ErrInvalidSignature)
	}

	verifier, err := release.NewSigstoreVerifier(release.SigstoreConfig{
		TrustedRootJSON: policy.TrustedRootJSON,
		Issuer:          policy.Issuer,
		Subject:         policy.Subject,
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
	}
	if err := verifier.Verify(ctx, bytes.NewReader(manifestBytes), bundleBytes); err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}

	return ParseManifest(manifestBytes)
}

// VerifyFile copies from r into dst while checking the exact byte count and
// lowercase SHA-256 digest declared in entry. Callers must discard dst if
// VerifyFile returns an error.
func VerifyFile(entry ManifestFile, r io.Reader, dst io.Writer) error {
	if err := validateManifestFile(entry); err != nil {
		return err
	}
	if r == nil || dst == nil {
		return fmt.Errorf("%w: missing reader or writer", ErrFileMismatch)
	}

	wantDigest, err := hex.DecodeString(entry.SHA256)
	if err != nil {
		return fmt.Errorf("%w: invalid expected digest", ErrInvalidManifest)
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(r, entry.Size+1))
	if err != nil {
		return fmt.Errorf("copy release file: %w", err)
	}
	if n > entry.Size {
		return fmt.Errorf("%w: %w", ErrFileMismatch, ErrFileTooLarge)
	}
	if n < entry.Size {
		return fmt.Errorf("%w: short read: got %d bytes, want %d", ErrFileMismatch, n, entry.Size)
	}

	gotDigest := h.Sum(nil)
	if subtle.ConstantTimeCompare(gotDigest, wantDigest) != 1 {
		return fmt.Errorf("%w: sha256 mismatch", ErrFileMismatch)
	}
	return nil
}
