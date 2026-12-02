package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/release"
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
