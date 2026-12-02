package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	realTestIssuer       = "https://token.actions.githubusercontent.com"
	realTestSubject      = "https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main"
	realTestSHA512Digest = "46d4e2f74c4877316640000a6fdf8a8b59f1e0847667973e9859f774dd31b8f1e0937813b777fb66a2ac67d50540fe34640966eee9fc2ccca387082b4c85cd3c"
)

func loadRealSigstoreFixtures(t *testing.T) (trustedRootJSON, bundleJSON []byte, digest []byte) {
	t.Helper()
	var err error
	trustedRootJSON, err = os.ReadFile(filepath.Join("testdata", "public-good.json"))
	if err != nil {
		t.Fatalf("read testdata trusted root: %v", err)
	}
	bundleJSON, err = os.ReadFile(filepath.Join("testdata", "sigstore.js@2.0.0-provenance.sigstore.json"))
	if err != nil {
		t.Fatalf("read testdata bundle: %v", err)
	}
	digest, err = hex.DecodeString(realTestSHA512Digest)
	if err != nil {
		t.Fatalf("decode testdata digest: %v", err)
	}
	return trustedRootJSON, bundleJSON, digest
}

func TestSigstoreVerifierRealBundle(t *testing.T) {
	trustedRootJSON, bundleJSON, digest := loadRealSigstoreFixtures(t)
	verifier, err := NewSigstoreVerifier(SigstoreConfig{
		TrustedRootJSON: trustedRootJSON,
		Issuer:          realTestIssuer,
		Subject:         realTestSubject,
	})
	if err != nil {
		t.Fatalf("NewSigstoreVerifier failed: %v", err)
	}

	if err := verifier.VerifyDigest(context.Background(), "sha512", digest, bundleJSON); err != nil {
		t.Fatalf("VerifyDigest valid real bundle failed: %v", err)
	}

	t.Run("tampered-artifact-reader", func(t *testing.T) {
		err := verifier.Verify(context.Background(), bytes.NewReader([]byte("tampered release artifact")), bundleJSON)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify tampered artifact err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered-digest", func(t *testing.T) {
		tampered := append([]byte(nil), digest...)
		tampered[0] ^= 0xff
		err := verifier.VerifyDigest(context.Background(), "sha512", tampered, bundleJSON)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("VerifyDigest tampered digest err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("wrong-subject", func(t *testing.T) {
		wrongSubject, err := NewSigstoreVerifier(SigstoreConfig{
			TrustedRootJSON: trustedRootJSON,
			Issuer:          realTestIssuer,
			Subject:         "https://github.com/sigstore/sigstore-js/.github/workflows/other.yml@refs/heads/main",
		})
		if err != nil {
			t.Fatalf("NewSigstoreVerifier failed: %v", err)
		}
		if err := wrongSubject.VerifyDigest(context.Background(), "sha512", digest, bundleJSON); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("wrong subject err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("wrong-issuer", func(t *testing.T) {
		wrongIssuer, err := NewSigstoreVerifier(SigstoreConfig{
			TrustedRootJSON: trustedRootJSON,
			Issuer:          "https://accounts.google.com",
			Subject:         realTestSubject,
		})
		if err != nil {
			t.Fatalf("NewSigstoreVerifier failed: %v", err)
		}
		if err := wrongIssuer.VerifyDigest(context.Background(), "sha512", digest, bundleJSON); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("wrong issuer err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("no-regex-wildcard-matching", func(t *testing.T) {
		regexVerifier, err := NewSigstoreVerifier(SigstoreConfig{
			TrustedRootJSON: trustedRootJSON,
			Issuer:          "https://token.actions.*",
			Subject:         ".*",
		})
		if err != nil {
			t.Fatalf("NewSigstoreVerifier failed: %v", err)
		}
		if err := regexVerifier.VerifyDigest(context.Background(), "sha512", digest, bundleJSON); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("regex wildcard identity was accepted or wrong err = %v", err)
		}
	})

	t.Run("missing-bundle", func(t *testing.T) {
		if err := verifier.VerifyDigest(context.Background(), "sha512", digest, nil); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("nil bundle err = %v, want ErrInvalidSignature", err)
		}
		if err := verifier.Verify(context.Background(), bytes.NewReader([]byte("artifact")), []byte{}); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("empty bundle err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("malformed-bundle", func(t *testing.T) {
		for name, badBundle := range map[string][]byte{
			"invalid-json":     []byte("{not-json"),
			"truncated-bundle": bundleJSON[:len(bundleJSON)/2],
			"empty-json":       []byte("{}"),
		} {
			if err := verifier.VerifyDigest(context.Background(), "sha512", digest, badBundle); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("%s err = %v, want ErrInvalidSignature", name, err)
			}
		}
	})

	t.Run("tampered-bundle-signature", func(t *testing.T) {
		var parsed map[string]any
		if err := json.Unmarshal(bundleJSON, &parsed); err != nil {
			t.Fatal(err)
		}
		dsseEnv := parsed["dsseEnvelope"].(map[string]any)
		sigs := dsseEnv["signatures"].([]any)
		sigObj := sigs[0].(map[string]any)
		sigObj["sig"] = "AAAA"
		modified, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifier.VerifyDigest(context.Background(), "sha512", digest, modified); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("tampered bundle signature err = %v, want ErrInvalidSignature", err)
		}
	})
}

func TestSigstoreVerifierArtifactReaderAndNegativeControls(t *testing.T) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore failed: %v", err)
	}
	const (
		issuer  = "https://oidc.example.test"
		subject = "release-signer@example.test"
	)
	artifact := []byte("synthetic zedhub release binary payload")
	sum := sha256.Sum256(artifact)
	statement := fmt.Appendf(nil,
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"zedhub-test","digest":{"sha256":"%s"}}],"predicateType":"https://zedhub.invalid/test-provenance/v1","predicate":{}}`,
		hex.EncodeToString(sum[:]),
	)
	entity, err := vs.AttestHashedRekordV2(subject, issuer, statement)
	if err != nil {
		t.Fatalf("VirtualSigstore.AttestHashedRekordV2 failed: %v", err)
	}

	rekorLogs := vs.RekorLogs()
	for logIDHex, logEntry := range rekorLogs {
		rawID, err := hex.DecodeString(logIDHex)
		if err != nil {
			t.Fatalf("decode virtual rekor log id: %v", err)
		}
		copied := *logEntry
		copied.ID = rawID
		rekorLogs[logIDHex] = &copied
	}
	trustedRoot, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		vs.FulcioCertificateAuthorities(),
		nil,
		vs.TimestampingAuthorities(),
		rekorLogs,
	)
	if err != nil {
		t.Fatalf("NewTrustedRoot failed: %v", err)
	}
	trustedRootJSON, err := trustedRoot.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON trusted root failed: %v", err)
	}

	bundleJSON := marshalVirtualMessageBundle(t, entity)
	verifier, err := NewSigstoreVerifier(SigstoreConfig{
		TrustedRootJSON: trustedRootJSON,
		Issuer:          issuer,
		Subject:         subject,
	})
	if err != nil {
		t.Fatalf("NewSigstoreVerifier failed: %v", err)
	}

	if err := verifier.Verify(context.Background(), bytes.NewReader(artifact), bundleJSON); err != nil {
		t.Fatalf("Verify valid artifact reader failed: %v", err)
	}

	// Tampered artifact fails closed.
	tampered := append([]byte(nil), artifact...)
	tampered[0] ^= 0xff
	if err := verifier.Verify(context.Background(), bytes.NewReader(tampered), bundleJSON); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify tampered artifact err = %v, want ErrInvalidSignature", err)
	}

	// Wrong trusted root fails closed.
	realRootJSON, _, _ := loadRealSigstoreFixtures(t)
	wrongRootVerifier, err := NewSigstoreVerifier(SigstoreConfig{
		TrustedRootJSON: realRootJSON,
		Issuer:          issuer,
		Subject:         subject,
	})
	if err != nil {
		t.Fatalf("NewSigstoreVerifier wrong root failed: %v", err)
	}
	if err := wrongRootVerifier.Verify(context.Background(), bytes.NewReader(artifact), bundleJSON); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify with wrong trusted root err = %v, want ErrInvalidSignature", err)
	}

	// Stripped transparency log entry fails closed.
	var stripped protobundle.Bundle
	if err := protojson.Unmarshal(bundleJSON, &stripped); err != nil {
		t.Fatal(err)
	}
	stripped.VerificationMaterial.TlogEntries = nil
	strippedJSON, err := protojson.Marshal(&stripped)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(context.Background(), bytes.NewReader(artifact), strippedJSON); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify without tlog entry err = %v, want ErrInvalidSignature", err)
	}

	// Stripped observer timestamps (neither SET nor RFC3161 TSA) fail closed.
	var noTimestamp protobundle.Bundle
	if err := protojson.Unmarshal(bundleJSON, &noTimestamp); err != nil {
		t.Fatal(err)
	}
	noTimestamp.VerificationMaterial.TimestampVerificationData = nil
	for _, entry := range noTimestamp.VerificationMaterial.TlogEntries {
		entry.InclusionPromise = nil
	}
	noTimestampJSON, err := protojson.Marshal(&noTimestamp)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(context.Background(), bytes.NewReader(artifact), noTimestampJSON); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify without observer timestamps err = %v, want ErrInvalidSignature", err)
	}
}

func TestSigstoreVerifierInputBoundsAndConfigValidation(t *testing.T) {
	realRootJSON, bundleJSON, digest := loadRealSigstoreFixtures(t)

	if _, err := NewSigstoreVerifier(SigstoreConfig{Issuer: realTestIssuer, Subject: realTestSubject}); !errors.Is(err, ErrInvalidTrustedRoot) {
		t.Fatalf("empty trusted root err = %v, want ErrInvalidTrustedRoot", err)
	}
	if _, err := NewSigstoreVerifier(SigstoreConfig{TrustedRootJSON: []byte("{"), Issuer: realTestIssuer, Subject: realTestSubject}); !errors.Is(err, ErrInvalidTrustedRoot) {
		t.Fatalf("malformed trusted root err = %v, want ErrInvalidTrustedRoot", err)
	}
	if _, err := NewSigstoreVerifier(SigstoreConfig{TrustedRootJSON: make([]byte, maxMetadataSize+1), Issuer: realTestIssuer, Subject: realTestSubject}); !errors.Is(err, ErrMetadataTooLarge) {
		t.Fatalf("oversized trusted root err = %v, want ErrMetadataTooLarge", err)
	}
	if _, err := NewSigstoreVerifier(SigstoreConfig{TrustedRootJSON: realRootJSON, Issuer: "", Subject: realTestSubject}); !errors.Is(err, ErrInvalidVerifierConfig) {
		t.Fatalf("empty issuer err = %v, want ErrInvalidVerifierConfig", err)
	}
	if _, err := NewSigstoreVerifier(SigstoreConfig{TrustedRootJSON: realRootJSON, Issuer: realTestIssuer, Subject: ""}); !errors.Is(err, ErrInvalidVerifierConfig) {
		t.Fatalf("empty subject err = %v, want ErrInvalidVerifierConfig", err)
	}
	if _, err := NewSigstoreVerifier(SigstoreConfig{TrustedRootJSON: realRootJSON, Issuer: strings.Repeat("a", maxIdentityBytes+1), Subject: realTestSubject}); !errors.Is(err, ErrInvalidVerifierConfig) {
		t.Fatalf("oversized issuer err = %v, want ErrInvalidVerifierConfig", err)
	}

	verifier, err := NewSigstoreVerifier(SigstoreConfig{
		TrustedRootJSON: realRootJSON,
		Issuer:          realTestIssuer,
		Subject:         realTestSubject,
	})
	if err != nil {
		t.Fatalf("NewSigstoreVerifier failed: %v", err)
	}

	if err := verifier.Verify(context.Background(), &repeatingReader{remaining: maxArtifactSize + 1}, bundleJSON); !errors.Is(err, ErrArtifactTooLarge) {
		t.Fatalf("oversized artifact err = %v, want ErrArtifactTooLarge", err)
	}
	if err := verifier.VerifyDigest(context.Background(), "sha512", digest, make([]byte, maxMetadataSize+1)); !errors.Is(err, ErrMetadataTooLarge) {
		t.Fatalf("oversized bundle err = %v, want ErrMetadataTooLarge", err)
	}
	if err := verifier.VerifyDigest(context.Background(), "md5", digest[:16], bundleJSON); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("unsupported digest algorithm err = %v, want ErrInvalidSignature", err)
	}
}

func marshalVirtualMessageBundle(t *testing.T, entity *ca.TestEntity) []byte {
	t.Helper()
	vc, err := entity.VerificationContent()
	if err != nil {
		t.Fatalf("VerificationContent failed: %v", err)
	}
	sc, err := entity.SignatureContent()
	if err != nil {
		t.Fatalf("SignatureContent failed: %v", err)
	}
	env := sc.EnvelopeContent()
	if env == nil || env.RawEnvelope() == nil {
		t.Fatal("expected DSSE envelope content")
	}
	rawEnv := env.RawEnvelope()
	payloadBytes, err := base64.StdEncoding.DecodeString(rawEnv.Payload)
	if err != nil {
		t.Fatalf("decode DSSE payload: %v", err)
	}
	sigs := make([]*protodsse.Signature, 0, len(rawEnv.Signatures))
	for _, s := range rawEnv.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			t.Fatalf("decode DSSE signature: %v", err)
		}
		sigs = append(sigs, &protodsse.Signature{
			Sig:   sigBytes,
			Keyid: s.KeyID,
		})
	}
	tlogEntries, err := entity.TlogEntries()
	if err != nil {
		t.Fatalf("TlogEntries failed: %v", err)
	}
	protoEntries := make([]*protorekor.TransparencyLogEntry, 0, len(tlogEntries))
	for _, entry := range tlogEntries {
		protoEntries = append(protoEntries, entry.TransparencyLogEntry())
	}
	timestamps, err := entity.Timestamps()
	if err != nil {
		t.Fatalf("Timestamps failed: %v", err)
	}
	rfc3161 := make([]*protocommon.RFC3161SignedTimestamp, 0, len(timestamps))
	for _, ts := range timestamps {
		rfc3161 = append(rfc3161, &protocommon.RFC3161SignedTimestamp{SignedTimestamp: ts})
	}
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: vc.Certificate().Raw},
			},
			TlogEntries: protoEntries,
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: rfc3161,
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				Payload:     payloadBytes,
				PayloadType: rawEnv.PayloadType,
				Signatures:  sigs,
			},
		},
	}
	out, err := protojson.Marshal(pb)
	if err != nil {
		t.Fatalf("protojson.Marshal virtual bundle failed: %v", err)
	}
	return out
}
