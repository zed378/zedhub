package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	"github.com/zed378/zedhub/internal/release"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestReleaseToolsVerify(t *testing.T) {
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "artifact.bin")
	artifact := []byte("synthetic release-tools artifact")
	if err := os.WriteFile(artifactPath, artifact, 0o600); err != nil {
		t.Fatal(err)
	}

	// Raw Ed25519 verify positive and negative.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := release.SignEd25519(artifact, priv)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, "artifact.sig")
	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{
		"verify",
		"-artifact", artifactPath,
		"-signature", sigPath,
		"-public-key-hex", hex.EncodeToString(pub),
	}, &stdout, &stderr); err != nil {
		t.Fatalf("verify valid failed: %v (%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verified test artifact") {
		t.Fatalf("unexpected verify output: %q", stdout.String())
	}

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"verify",
		"-artifact", artifactPath,
		"-signature", sigPath,
		"-public-key-hex", hex.EncodeToString(otherPub),
	}, &stdout, &stderr); err == nil {
		t.Fatal("verify accepted wrong public key")
	}
}

func TestReleaseToolsManifestChecksumsSBOMAndSelfTest(t *testing.T) {
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "zedhub-controller")
	if err := os.WriteFile(artifactPath, []byte("synthetic controller binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	checksumsPath := filepath.Join(dir, "SHA256SUMS")

	var stdout, stderr bytes.Buffer
	if err := run([]string{
		"manifest",
		"-artifact", artifactPath,
		"-revision", "deadbeef",
		"-go-version", "go1.26.9",
		"-target", "linux-amd64",
		"-flags", "-trimpath,-buildvcs=false",
		"-output", manifestPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("manifest failed: %v", err)
	}
	if err := run([]string{
		"verify-manifest",
		"-manifest", manifestPath,
		"-artifact", artifactPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("verify-manifest failed: %v", err)
	}

	if err := run([]string{
		"checksums",
		"-output", checksumsPath,
		artifactPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("checksums failed: %v", err)
	}
	if err := run([]string{
		"verify-checksums",
		"-checksums", checksumsPath,
		artifactPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("verify-checksums failed: %v", err)
	}

	// SBOM generation and verification.
	modDir := filepath.Join(dir, "mod")
	if err := os.Mkdir(modDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "LICENSE"), []byte("SPDX-License-Identifier: Apache-2.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	modulesPath := filepath.Join(dir, "modules.json")
	modStream := func() []byte {
		var buf bytes.Buffer
		for _, item := range []any{
			map[string]any{"Path": "github.com/zed378/zedhub", "Main": true},
			map[string]any{"Path": "example.test/dep", "Version": "v0.1.0", "Dir": modDir},
		} {
			b, _ := json.Marshal(item)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		return buf.Bytes()
	}()
	if err := os.WriteFile(modulesPath, modStream, 0o600); err != nil {
		t.Fatal(err)
	}
	sbomPath := filepath.Join(dir, "sbom.cdx.json")
	if err := run([]string{
		"sbom",
		"-modules", modulesPath,
		"-version", "0.0.0-test",
		"-output", sbomPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("sbom failed: %v", err)
	}
	stdout.Reset()
	if err := run([]string{
		"verify-sbom",
		"-sbom", sbomPath,
		"-version", "0.0.0-test",
		"-modules", modulesPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("verify-sbom failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "components=1 unknown_licenses=0") {
		t.Fatalf("unexpected verify-sbom output: %q", stdout.String())
	}

	// Self-test runs end-to-end negative and positive harness cases.
	stdout.Reset()
	stderr.Reset()
	if err := run([]string{"self-test"}, &stdout, &stderr); err != nil {
		t.Fatalf("self-test failed: %v", err)
	}
	for _, want := range []string{
		"release_self_test=ed25519_harness=passed",
		"release_self_test=metadata_and_sbom_harness=passed",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("self-test missing %q in %q", want, stdout.String())
		}
	}
}

func TestReleaseToolsVerifySigstore(t *testing.T) {
	testdataDir := filepath.Join("..", "..", "internal", "release", "testdata")
	bundlePath := filepath.Join(testdataDir, "sigstore.js@2.0.0-provenance.sigstore.json")
	rootPath := filepath.Join(testdataDir, "public-good.json")
	const (
		realIssuer  = "https://token.actions.githubusercontent.com"
		realSubject = "https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main"
		realDigest  = "sha512:46d4e2f74c4877316640000a6fdf8a8b59f1e0847667973e9859f774dd31b8f1e0937813b777fb66a2ac67d50540fe34640966eee9fc2ccca387082b4c85cd3c"
	)

	var stdout, stderr bytes.Buffer
	if err := run([]string{
		"verify-sigstore",
		"-artifact-digest", realDigest,
		"-bundle", bundlePath,
		"-trusted-root", rootPath,
		"-issuer", realIssuer,
		"-subject", realSubject,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("verify-sigstore real bundle failed: %v (%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verified sigstore bundle") {
		t.Fatalf("unexpected verify-sigstore output: %q", stdout.String())
	}

	// Wrong subject and wrong digest fail closed.
	if err := run([]string{
		"verify-sigstore",
		"-artifact-digest", realDigest,
		"-bundle", bundlePath,
		"-trusted-root", rootPath,
		"-issuer", realIssuer,
		"-subject", "https://github.com/sigstore/sigstore-js/.github/workflows/other.yml@refs/heads/main",
	}, &stdout, &stderr); err == nil {
		t.Fatal("verify-sigstore accepted wrong subject")
	}

	// Exercise the file-artifact path (-artifact) end-to-end.
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore failed: %v", err)
	}
	const (
		virtIssuer  = "https://oidc.example.test"
		virtSubject = "release-signer@example.test"
	)
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "zedhub-test.bin")
	artifact := []byte("synthetic release-tools sigstore artifact")
	if err := os.WriteFile(artifactPath, artifact, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifact)
	statement := fmt.Appendf(nil,
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"zedhub-test.bin","digest":{"sha256":"%s"}}],"predicateType":"https://zedhub.invalid/test-provenance/v1","predicate":{}}`,
		hex.EncodeToString(sum[:]),
	)
	entity, err := vs.AttestHashedRekordV2(virtSubject, virtIssuer, statement)
	if err != nil {
		t.Fatalf("AttestHashedRekordV2 failed: %v", err)
	}
	rekorLogs := vs.RekorLogs()
	for logIDHex, logEntry := range rekorLogs {
		rawID, err := hex.DecodeString(logIDHex)
		if err != nil {
			t.Fatal(err)
		}
		copied := *logEntry
		copied.ID = rawID
		rekorLogs[logIDHex] = &copied
	}
	tr, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		vs.FulcioCertificateAuthorities(),
		nil,
		vs.TimestampingAuthorities(),
		rekorLogs,
	)
	if err != nil {
		t.Fatal(err)
	}
	trJSON, err := tr.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	virtRootPath := filepath.Join(dir, "trusted-root.json")
	if err := os.WriteFile(virtRootPath, trJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	virtBundlePath := filepath.Join(dir, "zedhub-test.bin.sigstore.json")
	if err := os.WriteFile(virtBundlePath, marshalVirtualDSSEBundle(t, entity), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if err := run([]string{
		"verify-sigstore",
		"-artifact", artifactPath,
		"-bundle", virtBundlePath,
		"-trusted-root", virtRootPath,
		"-issuer", virtIssuer,
		"-subject", virtSubject,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("verify-sigstore artifact file failed: %v (%s)", err, stderr.String())
	}

	// Missing bundle and tampered artifact fail closed.
	if err := run([]string{
		"verify-sigstore",
		"-artifact", artifactPath,
		"-bundle", filepath.Join(dir, "missing.sigstore.json"),
		"-trusted-root", virtRootPath,
		"-issuer", virtIssuer,
		"-subject", virtSubject,
	}, &stdout, &stderr); err == nil {
		t.Fatal("verify-sigstore accepted missing bundle")
	}

	if err := os.WriteFile(artifactPath, []byte("tampered artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"verify-sigstore",
		"-artifact", artifactPath,
		"-bundle", virtBundlePath,
		"-trusted-root", virtRootPath,
		"-issuer", virtIssuer,
		"-subject", virtSubject,
	}, &stdout, &stderr); err == nil {
		t.Fatal("verify-sigstore accepted tampered artifact")
	}
}

func marshalVirtualDSSEBundle(t *testing.T, entity *ca.TestEntity) []byte {
	t.Helper()
	vc, err := entity.VerificationContent()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := entity.SignatureContent()
	if err != nil {
		t.Fatal(err)
	}
	rawEnv := sc.EnvelopeContent().RawEnvelope()
	payloadBytes, err := base64.StdEncoding.DecodeString(rawEnv.Payload)
	if err != nil {
		t.Fatal(err)
	}
	sigs := make([]*protodsse.Signature, 0, len(rawEnv.Signatures))
	for _, s := range rawEnv.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, &protodsse.Signature{Sig: sigBytes, Keyid: s.KeyID})
	}
	tlogEntries, err := entity.TlogEntries()
	if err != nil {
		t.Fatal(err)
	}
	protoEntries := make([]*protorekor.TransparencyLogEntry, 0, len(tlogEntries))
	for _, entry := range tlogEntries {
		protoEntries = append(protoEntries, entry.TransparencyLogEntry())
	}
	timestamps, err := entity.Timestamps()
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
	}
	return out
}
