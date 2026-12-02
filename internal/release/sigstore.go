// Package release contains release-integrity helpers and offline Sigstore
// bundle verification (ADR-028, ADR-052).
package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

var (
	// ErrInvalidTrustedRoot indicates missing or malformed Sigstore trusted-root material.
	ErrInvalidTrustedRoot = errors.New("invalid sigstore trusted root")
	// ErrInvalidVerifierConfig indicates missing or invalid Sigstore identity pin settings.
	ErrInvalidVerifierConfig = errors.New("invalid sigstore verifier configuration")
)

const maxIdentityBytes = 4096

// SigstoreConfig configures offline Sigstore bundle verification against an
// embedded or caller-supplied trusted root and one exact certificate identity
// pin (ADR-028, ADR-052). Regular-expression identity matching is not used.
type SigstoreConfig struct {
	TrustedRootJSON []byte
	Issuer          string
	Subject         string
}

// SigstoreVerifier wraps sigstore-go for offline release bundle verification.
type SigstoreVerifier struct {
	verifier     *verify.Verifier
	certIdentity verify.CertificateIdentity
}

// NewSigstoreVerifier constructs an offline verifier that enforces
// transparency-log inclusion, observer timestamps, and exact issuer/subject
// certificate identity matching (ADR-028, ADR-052).
func NewSigstoreVerifier(cfg SigstoreConfig) (*SigstoreVerifier, error) {
	if len(cfg.TrustedRootJSON) == 0 {
		return nil, fmt.Errorf("%w: empty trusted root", ErrInvalidTrustedRoot)
	}
	if int64(len(cfg.TrustedRootJSON)) > maxMetadataSize {
		return nil, ErrMetadataTooLarge
	}
	if strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.Subject) == "" {
		return nil, fmt.Errorf("%w: exact issuer and subject are required", ErrInvalidVerifierConfig)
	}
	if len(cfg.Issuer) > maxIdentityBytes || len(cfg.Subject) > maxIdentityBytes {
		return nil, fmt.Errorf("%w: issuer or subject exceeds %d-byte limit", ErrInvalidVerifierConfig, maxIdentityBytes)
	}

	trustedRoot, err := root.NewTrustedRootFromJSON(cfg.TrustedRootJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTrustedRoot, err)
	}
	if len(trustedRoot.FulcioCertificateAuthorities()) == 0 || len(trustedRoot.RekorLogs()) == 0 {
		return nil, fmt.Errorf("%w: trusted root requires at least one Fulcio CA and Rekor log", ErrInvalidTrustedRoot)
	}

	// ADR-028: pin one exact issuer and subject without regex matching.
	certID, err := verify.NewShortCertificateIdentity(cfg.Issuer, "", cfg.Subject, "")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidVerifierConfig, err)
	}

	verifierOpts := []verify.VerifierOption{
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
	}
	// SCTs are required whenever the trusted root lists CT logs. The root is the
	// embedded, versioned trust policy (ADR-028), not caller-chosen input, so the
	// production snapshot must include CT logs (PG-06). Synthetic test roots have
	// none because the sigstore-go test CA issues certificates without SCTs.
	if len(trustedRoot.CTLogs()) > 0 {
		verifierOpts = append(verifierOpts, verify.WithSignedCertificateTimestamps(1))
	}

	v, err := verify.NewVerifier(trustedRoot, verifierOpts...)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidVerifierConfig, err)
	}

	return &SigstoreVerifier{
		verifier:     v,
		certIdentity: certID,
	}, nil
}

// Verify checks an artifact byte stream against a Sigstore bundle offline.
func (v *SigstoreVerifier) Verify(ctx context.Context, artifact io.Reader, bundleJSON []byte) error {
	if v == nil || v.verifier == nil {
		return fmt.Errorf("%w: uninitialized verifier", ErrInvalidVerifierConfig)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if artifact == nil {
		return fmt.Errorf("%w: missing artifact reader", ErrInvalidSignature)
	}
	artifactBytes, err := readBoundedReader(artifact, maxArtifactSize, ErrArtifactTooLarge)
	if err != nil {
		return err
	}
	return v.verifyWithArtifactPolicy(bundleJSON, verify.WithArtifact(bytes.NewReader(artifactBytes)))
}

// VerifyDigest checks an already-computed artifact digest against a Sigstore bundle offline.
func (v *SigstoreVerifier) VerifyDigest(ctx context.Context, algorithm string, digest []byte, bundleJSON []byte) error {
	if v == nil || v.verifier == nil {
		return fmt.Errorf("%w: uninitialized verifier", ErrInvalidVerifierConfig)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	expectedLen, ok := expectedDigestSize(algorithm)
	if !ok {
		return fmt.Errorf("%w: unsupported digest algorithm %q", ErrInvalidSignature, algorithm)
	}
	if len(digest) != expectedLen {
		return fmt.Errorf("%w: invalid %s digest length %d", ErrInvalidSignature, algorithm, len(digest))
	}
	return v.verifyWithArtifactPolicy(bundleJSON, verify.WithArtifactDigest(algorithm, digest))
}

func (v *SigstoreVerifier) verifyWithArtifactPolicy(bundleJSON []byte, artifactOpt verify.ArtifactPolicyOption) error {
	if len(bundleJSON) == 0 {
		return fmt.Errorf("%w: missing sigstore bundle", ErrInvalidSignature)
	}
	if int64(len(bundleJSON)) > maxMetadataSize {
		return ErrMetadataTooLarge
	}

	b := &bundle.Bundle{}
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("%w: malformed sigstore bundle: %v", ErrInvalidSignature, err)
	}

	policy := verify.NewPolicy(artifactOpt, verify.WithCertificateIdentity(v.certIdentity))
	if _, err := v.verifier.Verify(b, policy); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return nil
}

// ReadSigstoreMetadata reads a bounded trusted-root or Sigstore bundle file.
func ReadSigstoreMetadata(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty metadata path", ErrInvalidSignature)
	}
	return readBoundedFile(path, maxMetadataSize, ErrMetadataTooLarge)
}

func readBoundedReader(r io.Reader, limit int64, tooLargeErr error) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read bounded input: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, tooLargeErr
	}
	return data, nil
}

func expectedDigestSize(algorithm string) (int, bool) {
	switch algorithm {
	case "sha256":
		return sha256.Size, true
	case "sha384":
		return sha512.Size384, true
	case "sha512":
		return sha512.Size, true
	default:
		return 0, false
	}
}
