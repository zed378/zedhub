# Sigstore Test Fixtures

These public test fixtures are copied verbatim from `github.com/sigstore/sigstore-go` (`v1.4.1`) in the local Go module cache for offline P0-09 release-bundle verification tests (ADR-052).

- `sigstore.js@2.0.0-provenance.sigstore.json`
  - Origin: `github.com/sigstore/sigstore-go@v1.4.1/pkg/testing/data/bundles/sigstore.js@2.0.0-provenance.sigstore.json`
  - License: Apache-2.0 (`github.com/sigstore/sigstore-go@v1.4.1/LICENSE`)
  - Subject SAN: `https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main`
  - OIDC Issuer: `https://token.actions.githubusercontent.com`
  - Artifact digest (`sha512`): `46d4e2f74c4877316640000a6fdf8a8b59f1e0847667973e9859f774dd31b8f1e0937813b777fb66a2ac67d50540fe34640966eee9fc2ccca387082b4c85cd3c`

- `public-good.json`
  - Origin: `github.com/sigstore/sigstore-go@v1.4.1/pkg/testing/data/trusted-roots/public-good.json`
  - License: Apache-2.0 (`github.com/sigstore/sigstore-go@v1.4.1/LICENSE`)
  - Content: Public Sigstore trust-root snapshot matching the `sigstore.js@2.0.0` provenance bundle.

These files contain public verification metadata only and no private keys or credentials. They are test-only fixtures and do not represent Zedhub's production signer identity (SG-09).
