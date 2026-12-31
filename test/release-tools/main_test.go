package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// One release ships the same binary name for several platforms; the SBOM must
// keep them apart instead of rejecting them as duplicates.
func TestArtifactSBOMSeparatesSameNameAcrossPlatforms(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	for _, arch := range []string{"amd64", "arm64"} {
		path := filepath.Join(dir, "linux-"+arch, "tiny")
		cmd := exec.Command("go", "build", "-trimpath", "-o", path, "./testdata/tiny")
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build tiny for %s: %v\n%s", arch, err, output)
		}
		paths = append(paths, path)
	}
	moduleCache := filepath.Join(dir, "empty-module-cache")
	if err := os.Mkdir(moduleCache, 0o700); err != nil {
		t.Fatal(err)
	}
	sbom, err := release.GenerateArtifactSBOM("0.0.0-test", paths, moduleCache)
	if err != nil {
		t.Fatalf("generate SBOM for same name on two platforms: %v", err)
	}
	for _, want := range []string{`"artifact:tiny_linux_amd64"`, `"artifact:tiny_linux_arm64"`} {
		if !bytes.Contains(sbom, []byte(want)) {
			t.Fatalf("SBOM lacks %s", want)
		}
	}
}

func TestArtifactSBOMUsesEmbeddedBuildInfoAndRejectsChangedArtifact(t *testing.T) {
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "tiny")
	cmd := exec.Command("go", "build", "-trimpath", "-o", artifactPath, "./testdata/tiny")
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build tiny artifact: %v\n%s", err, output)
	}
	info, err := buildinfo.ReadFile(artifactPath)
	if err != nil {
		t.Fatalf("read tiny artifact build info: %v", err)
	}
	if len(info.Deps) == 0 {
		t.Fatal("tiny artifact must link a third-party module for inventory coverage")
	}

	moduleCache := filepath.Join(dir, "empty-module-cache")
	if err := os.Mkdir(moduleCache, 0o700); err != nil {
		t.Fatal(err)
	}
	sbomPath := filepath.Join(dir, "tiny.cdx.json")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"sbom", "-version", "0.0.0-test", "-output", sbomPath, "-module-cache", moduleCache, artifactPath}, &stdout, &stderr); err != nil {
		t.Fatalf("generate artifact SBOM: %v\n%s", err, stderr.String())
	}
	sbom, err := os.ReadFile(sbomPath)
	if err != nil {
		t.Fatal(err)
	}
	repeatedSBOM, err := release.GenerateArtifactSBOM("0.0.0-test", []string{artifactPath}, moduleCache)
	if err != nil {
		t.Fatalf("regenerate artifact SBOM: %v", err)
	}
	if !bytes.Equal(sbom, repeatedSBOM) {
		t.Fatal("artifact SBOM encoding is not deterministic")
	}
	var doc struct {
		Metadata struct {
			Component struct {
				Version string `json:"version"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
			BOMRef  string `json:"bom-ref"`
			Hashes  []struct {
				Algorithm string `json:"alg"`
				Content   string `json:"content"`
			} `json:"hashes"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(sbom, &doc); err != nil {
		t.Fatalf("decode generated SBOM: %v", err)
	}
	if doc.Metadata.Component.Version != "0.0.0-test" {
		t.Fatalf("SBOM release version = %q", doc.Metadata.Component.Version)
	}
	artifactComponents := make([]struct {
		Name       string `json:"name"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	}, 0)
	moduleComponents := make(map[string]struct {
		Version    string `json:"version"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	})
	for _, component := range doc.Components {
		if component.Type == "application" && component.Name == filepath.Base(artifactPath)+"_"+runtime.GOOS+"_"+runtime.GOARCH {
			if len(component.Hashes) != 1 || component.Hashes[0].Algorithm != "SHA-256" {
				t.Fatalf("artifact hash metadata = %+v", component.Hashes)
			}
			artifactComponents = append(artifactComponents, struct {
				Name       string `json:"name"`
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			}{component.Name, component.Properties})
		}
		if component.Type == "library" {
			moduleComponents[component.Name] = struct {
				Version    string `json:"version"`
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			}{component.Version, component.Properties}
		}
	}
	if len(artifactComponents) != 1 || len(moduleComponents) != len(info.Deps) {
		t.Fatalf("artifact/module component counts = %d/%d, build info dependencies = %d", len(artifactComponents), len(moduleComponents), len(info.Deps))
	}
	properties := func(values []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}) map[string]string {
		result := make(map[string]string, len(values))
		for _, property := range values {
			result[property.Name] = property.Value
		}
		return result
	}
	artifactProperties := properties(artifactComponents[0].Properties)
	if artifactProperties["go.version"] != info.GoVersion || artifactProperties["go.main.path"] != info.Main.Path || artifactProperties["go.main.version"] != info.Main.Version || artifactProperties["go.main.sum"] != info.Main.Sum {
		t.Fatalf("SBOM main build properties = %+v, build info main=%+v go=%s", artifactProperties, info.Main, info.GoVersion)
	}
	for i, dep := range info.Deps {
		got, ok := moduleComponents[dep.Path]
		if !ok || got.Version != dep.Version {
			t.Fatalf("dependency %d %s@%s absent or mismatched from SBOM: %+v", i, dep.Path, dep.Version, got)
		}
		gotProperties := properties(got.Properties)
		if gotProperties["go.sum"] != dep.Sum {
			t.Fatalf("dependency %d sum = %q, build info has %q", i, gotProperties["go.sum"], dep.Sum)
		}
		if dep.Replace == nil {
			if gotProperties["go.replace.path"] != "" || gotProperties["go.replace.version"] != "" || gotProperties["go.replace.sum"] != "" {
				t.Fatalf("dependency %d has unexpected replacement metadata: %+v", i, gotProperties)
			}
		} else if gotProperties["go.replace.path"] != dep.Replace.Path || gotProperties["go.replace.version"] != dep.Replace.Version || gotProperties["go.replace.sum"] != dep.Replace.Sum {
			t.Fatalf("dependency %d replacement = %+v, build info has %+v", i, gotProperties, dep.Replace)
		}
	}
	if err := release.VerifyArtifactSBOM(sbom, "0.0.0-test", []string{artifactPath}, moduleCache, true); err != nil {
		t.Fatalf("verify matching artifact SBOM: %v", err)
	}
	if err := run([]string{"verify-sbom", "-sbom", sbomPath, "-version", "0.0.0-test", "-module-cache", moduleCache, "-allow-unknown", artifactPath}, &stdout, &stderr); err != nil {
		t.Fatalf("verify matching artifact SBOM command: %v", err)
	}
	if err := release.VerifyArtifactSBOM(sbom, "0.0.0-test", []string{artifactPath}, moduleCache, false); !errors.Is(err, release.ErrUnknownLicense) {
		t.Fatalf("unknown license verification error = %v, want ErrUnknownLicense", err)
	}

	if err := os.WriteFile(artifactPath, append(mustReadFile(t, artifactPath), 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := release.VerifyArtifactSBOM(sbom, "0.0.0-test", []string{artifactPath}, moduleCache, true); !errors.Is(err, release.ErrSBOMMismatch) {
		t.Fatalf("tampered artifact verification error = %v, want ErrSBOMMismatch", err)
	}
}

func TestArtifactSBOMAddsConsoleRuntimePackagesToControllerOnly(t *testing.T) {
	dir := t.TempDir()
	controllerPath := filepath.Join(dir, "zedhub-controller")
	relayPath := filepath.Join(dir, "zedhub-relay")
	for _, dst := range []string{controllerPath, relayPath} {
		cmd := exec.Command("go", "build", "-trimpath", "-o", dst, "./testdata/tiny")
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", dst, err, output)
		}
	}
	// Bytes after the program do not change its build information.
	placeholder := mustReadFile(t, controllerPath)
	if err := os.WriteFile(controllerPath, append(bytes.Clone(placeholder), "dist/_app/immutable/x.js"...), 0o600); err != nil {
		t.Fatal(err)
	}
	moduleCache := filepath.Join(dir, "empty-module-cache")
	if err := os.Mkdir(moduleCache, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join("..", "..", "console", "package-lock.json")

	// Non-controller artifact keeps its SBOM byte for byte with or without the console lockfile.
	relayWithout, err := release.GenerateArtifactSBOM("0.0.0-test", []string{relayPath}, moduleCache)
	if err != nil {
		t.Fatalf("relay SBOM without console lock: %v", err)
	}
	relayWith, err := release.GenerateArtifactSBOMWithConsole("0.0.0-test", []string{relayPath}, moduleCache, lockPath)
	if err != nil {
		t.Fatalf("relay SBOM with console lock: %v", err)
	}
	if !bytes.Equal(relayWithout, relayWith) {
		t.Fatal("non-controller SBOM changed when console lockfile was supplied")
	}
	if bytes.Contains(relayWith, []byte("pkg:npm/")) {
		t.Fatal("non-controller SBOM must not contain npm components")
	}

	// Controller artifact receives the reviewed npm runtime components via CLI.
	sbomPath := filepath.Join(dir, "controller.cdx.json")
	var stdout, stderr bytes.Buffer
	if err := run([]string{
		"sbom",
		"-version", "0.0.0-test",
		"-output", sbomPath,
		"-module-cache", moduleCache,
		"-console-lock", lockPath,
		controllerPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("sbom command for controller: %v\n%s", err, stderr.String())
	}
	controllerSBOM := mustReadFile(t, sbomPath)
	repeated, err := release.GenerateArtifactSBOMWithConsole("0.0.0-test", []string{controllerPath}, moduleCache, lockPath)
	if err != nil {
		t.Fatalf("regenerate controller SBOM: %v", err)
	}
	if !bytes.Equal(controllerSBOM, repeated) {
		t.Fatal("controller SBOM is not deterministic")
	}

	for _, want := range []string{
		`"purl":"pkg:npm/%40sveltejs/kit@`,
		`"purl":"pkg:npm/devalue@`,
		`"purl":"pkg:npm/rolldown@`,
		`"purl":"pkg:npm/svelte@`,
		`"purl":"pkg:npm/vite@`,
		`"alg":"SHA-512"`,
		`"name":"npm.integrity"`,
	} {
		if !bytes.Contains(controllerSBOM, []byte(want)) {
			t.Fatalf("controller SBOM missing %s", want)
		}
	}

	if err := run([]string{
		"verify-sbom",
		"-sbom", sbomPath,
		"-version", "0.0.0-test",
		"-module-cache", moduleCache,
		"-console-lock", lockPath,
		"-allow-unknown",
		controllerPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("verify-sbom controller with console lock: %v\n%s", err, stderr.String())
	}

	// Without the lockfile the console cannot be described.
	if err := release.VerifyArtifactSBOM(controllerSBOM, "0.0.0-test", []string{controllerPath}, moduleCache, true); err == nil {
		t.Fatal("an SBOM of a program with the console was accepted without the lockfile")
	}

	// A controller with only the placeholder page holds no npm code.
	if err := os.WriteFile(controllerPath, placeholder, 0o600); err != nil {
		t.Fatal(err)
	}
	plain, err := release.GenerateArtifactSBOMWithConsole("0.0.0-test", []string{controllerPath}, moduleCache, lockPath)
	if err != nil || bytes.Contains(plain, []byte("pkg:npm/")) {
		t.Fatalf("placeholder controller: err = %v, npm components present", err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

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
