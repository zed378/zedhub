// Package update verifies signed release manifests, compares versions, selects
// target entries, and checks streamed release files (ADR-234).
// It contains no network, service, or installation code.
package update

import (
	"errors"
	"strings"
)

const (
	// ReleaseIssuer is the OIDC issuer pinned by ADR-064.
	ReleaseIssuer = "https://github.com/login/oauth"

	// ReleaseSubject is the dedicated release GitHub account email (ADR-064).
	// It stays empty until the owner supplies it (SG-09), so DefaultPolicy
	// refuses every source.
	ReleaseSubject = ""
)

var (
	// ErrNoReleaseIdentity indicates the compiled-in or supplied signer identity is unset.
	ErrNoReleaseIdentity = errors.New("update: no release signer identity configured")
	// ErrInvalidPolicy indicates a missing or unusable trust-root policy.
	ErrInvalidPolicy = errors.New("update: invalid verification policy")
	// ErrInvalidManifest indicates a malformed or policy-violating manifest.
	ErrInvalidManifest = errors.New("update: invalid manifest")
	// ErrManifestTooLarge indicates the raw manifest exceeds MaxManifestBytes.
	ErrManifestTooLarge = errors.New("update: manifest exceeds size limit")
	// ErrInvalidSignature indicates missing, malformed, or untrusted signature material.
	ErrInvalidSignature = errors.New("update: invalid release signature")
	// ErrInvalidVersion indicates a version string that does not follow the release format.
	ErrInvalidVersion = errors.New("update: invalid version")
	// ErrDevVersion indicates a development build version, which cannot be updated or installed.
	ErrDevVersion = errors.New("update: development version is not eligible for updates")
	// ErrVersionNotNewer indicates the candidate version is lower than or equal to the current one.
	ErrVersionNotNewer = errors.New("update: candidate version is not newer than current version")
	// ErrTargetNotFound indicates the manifest has no entries for the requested target.
	ErrTargetNotFound = errors.New("update: target not found in manifest")
	// ErrFileMismatch indicates a streamed file failed its expected size or SHA-256 check.
	ErrFileMismatch = errors.New("update: file size or digest mismatch")
	// ErrFileTooLarge indicates a streamed file exceeded its declared size.
	ErrFileTooLarge = errors.New("update: file exceeds expected size")
)

// Policy configures offline Sigstore verification of a release manifest.
// All fields must be compiled into or explicitly trusted by the caller.
type Policy struct {
	Issuer          string
	Subject         string
	TrustedRootJSON []byte
}

// DefaultPolicy returns the compiled-in release policy. Until SG-09 supplies
// the signer email and the production trust-root snapshot is embedded,
// DefaultPolicy refuses every source with ErrNoReleaseIdentity.
func DefaultPolicy() Policy {
	return Policy{
		Issuer:  ReleaseIssuer,
		Subject: ReleaseSubject,
	}
}

func (p Policy) check() error {
	if strings.TrimSpace(p.Issuer) == "" || strings.TrimSpace(p.Subject) == "" {
		return ErrNoReleaseIdentity
	}
	if len(p.TrustedRootJSON) == 0 {
		return ErrInvalidPolicy
	}
	return nil
}
