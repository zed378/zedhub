// Command release-tools contains developer-only release integrity utilities for P0-09.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/release"
)

const maxToolInputBytes int64 = 64 << 20

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: release-tools verify|verify-sigstore|manifest|verify-manifest|checksums|verify-checksums|sbom|verify-sbom|self-test [flags]")
	}
	switch args[0] {
	case "verify":
		return verifyCmd(args[1:], stdout, stderr)
	case "verify-sigstore":
		return verifySigstoreCmd(args[1:], stdout, stderr)
	case "manifest":
		return manifestCmd(args[1:], stdout, stderr)
	case "verify-manifest":
		return verifyManifestCmd(args[1:], stdout, stderr)
	case "checksums":
		return checksumsCmd(args[1:], stdout, stderr)
	case "verify-checksums":
		return verifyChecksumsCmd(args[1:], stdout, stderr)
	case "sbom":
		return writeSBOMCmd(args[1:], stderr)
	case "verify-sbom":
		return verifySBOMCmd(args[1:], stdout, stderr)
	case "self-test":
		return selfTestCmd(args[1:], stdout)
	default:
		return fmt.Errorf("unknown release-tools command %q", args[0])
	}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func readBoundedFile(path string, limit int64) (data []byte, err error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, f.Close())
	}()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d-byte limit", filepath.Base(path), limit)
	}
	return data, nil
}

func verifyCmd(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("verify", stderr)
	artifactPath := flags.String("artifact", "", "artifact file")
	signaturePath := flags.String("signature", "", "raw Ed25519 signature file")
	publicKeyHex := flags.String("public-key-hex", "", "expected disposable Ed25519 public key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *artifactPath == "" || *signaturePath == "" || *publicKeyHex == "" {
		return errors.New("artifact, signature, and public-key-hex are required")
	}
	publicKey, err := hex.DecodeString(*publicKeyHex)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return errors.New("public-key-hex must encode one Ed25519 public key")
	}
	signature, err := readBoundedFile(*signaturePath, 1<<20)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	root, err := os.OpenRoot(filepath.Dir(*artifactPath))
	if err != nil {
		return fmt.Errorf("open artifact root: %w", err)
	}
	defer func() {
		_ = root.Close()
	}()
	f, err := root.Open(filepath.Base(*artifactPath))
	if err != nil {
		return fmt.Errorf("open artifact: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	verifier := release.Ed25519Verifier{PublicKey: ed25519.PublicKey(publicKey)}
	if err := verifier.Verify(context.Background(), f, signature); err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	_, err = fmt.Fprintln(stdout, "verified test artifact")
	return err
}

func verifySigstoreCmd(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("verify-sigstore", stderr)
	artifactPath := flags.String("artifact", "", "artifact file path")
	artifactDigest := flags.String("artifact-digest", "", "artifact digest as <alg>:<hex> (sha256, sha384, or sha512)")
	bundlePath := flags.String("bundle", "", "Sigstore bundle JSON file path")
	trustedRootPath := flags.String("trusted-root", "", "Sigstore trusted-root JSON file path")
	issuer := flags.String("issuer", "", "expected exact OIDC issuer")
	subject := flags.String("subject", "", "expected exact certificate SAN subject")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if (*artifactPath == "" && *artifactDigest == "") || (*artifactPath != "" && *artifactDigest != "") {
		return errors.New("exactly one of artifact or artifact-digest is required")
	}
	if *bundlePath == "" || *trustedRootPath == "" || *issuer == "" || *subject == "" {
		return errors.New("bundle, trusted-root, issuer, and subject are required")
	}

	trustedRootJSON, err := release.ReadSigstoreMetadata(*trustedRootPath)
	if err != nil {
		return fmt.Errorf("read trusted root: %w", err)
	}
	bundleJSON, err := release.ReadSigstoreMetadata(*bundlePath)
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}

	verifier, err := release.NewSigstoreVerifier(release.SigstoreConfig{
		TrustedRootJSON: trustedRootJSON,
		Issuer:          *issuer,
		Subject:         *subject,
	})
	if err != nil {
		return fmt.Errorf("sigstore verifier config: %w", err)
	}

	if *artifactDigest != "" {
		alg, hexDigest, ok := strings.Cut(*artifactDigest, ":")
		if !ok || alg == "" || hexDigest == "" || len(hexDigest) > 128 {
			return errors.New("artifact-digest must be <alg>:<hex>")
		}
		digestBytes, err := hex.DecodeString(hexDigest)
		if err != nil {
			return fmt.Errorf("decode artifact-digest hex: %w", err)
		}
		if err := verifier.VerifyDigest(context.Background(), alg, digestBytes, bundleJSON); err != nil {
			return fmt.Errorf("sigstore verification failed: %w", err)
		}
		_, err = fmt.Fprintln(stdout, "verified sigstore bundle")
		return err
	}

	root, err := os.OpenRoot(filepath.Dir(*artifactPath))
	if err != nil {
		return fmt.Errorf("open artifact root: %w", err)
	}
	defer func() {
		_ = root.Close()
	}()
	f, err := root.Open(filepath.Base(*artifactPath))
	if err != nil {
		return fmt.Errorf("open artifact: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	if err := verifier.Verify(context.Background(), f, bundleJSON); err != nil {
		return fmt.Errorf("sigstore verification failed: %w", err)
	}
	_, err = fmt.Fprintln(stdout, "verified sigstore bundle")
	return err
}

func manifestCmd(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("manifest", stderr)
	artifactPath := flags.String("artifact", "", "artifact file")
	revision := flags.String("revision", "", "source revision")
	goVersion := flags.String("go-version", "", "Go toolchain version")
	target := flags.String("target", "", "target os-arch")
	flagList := flags.String("flags", "", "comma-separated build flags")
	outputPath := flags.String("output", "", "manifest output path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *artifactPath == "" || *revision == "" || *goVersion == "" || *target == "" || *outputPath == "" {
		return errors.New("artifact, revision, go-version, target, and output are required")
	}
	artifactBytes, err := readBoundedFile(*artifactPath, maxToolInputBytes)
	if err != nil {
		return fmt.Errorf("read artifact: %w", err)
	}
	digest := sha256.Sum256(artifactBytes)
	var parsedFlags []string
	for _, f := range strings.Split(*flagList, ",") {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			parsedFlags = append(parsedFlags, trimmed)
		}
	}
	m := release.Manifest{
		SourceRevision: *revision,
		GoVersion:      *goVersion,
		Target:         *target,
		Flags:          parsedFlags,
		Artifact:       filepath.Base(*artifactPath),
		SHA256:         hex.EncodeToString(digest[:]),
	}
	if err := release.WriteManifest(*outputPath, m); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote manifest %s\n", *outputPath)
	return err
}

func verifyManifestCmd(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("verify-manifest", stderr)
	manifestPath := flags.String("manifest", "", "manifest JSON path")
	artifactPath := flags.String("artifact", "", "artifact path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" || *artifactPath == "" {
		return errors.New("manifest and artifact are required")
	}
	if err := release.VerifyManifest(*manifestPath, *artifactPath); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, "verified manifest")
	return err
}

func checksumsCmd(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("checksums", stderr)
	outputPath := flags.String("output", "", "checksums output path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	artifacts := flags.Args()
	if *outputPath == "" || len(artifacts) == 0 {
		return errors.New("output and at least one artifact are required")
	}
	if err := release.WriteChecksumsText(*outputPath, artifacts); err != nil {
		return err
	}
	_, err := fmt.Fprintf(stdout, "wrote checksums %s\n", *outputPath)
	return err
}

func verifyChecksumsCmd(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("verify-checksums", stderr)
	checksumsPath := flags.String("checksums", "", "checksums file path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	artifacts := flags.Args()
	if *checksumsPath == "" || len(artifacts) == 0 {
		return errors.New("checksums and at least one artifact are required")
	}
	if err := release.VerifyChecksumsFile(*checksumsPath, artifacts); err != nil {
		return err
	}
	_, err := fmt.Fprintf(stdout, "verified checksums for %d artifact(s)\n", len(artifacts))
	return err
}

func writeSBOMCmd(args []string, stderr io.Writer) error {
	flags := newFlagSet("sbom", stderr)
	moduleListPath := flags.String("modules", "", "JSON stream from go list -m -json all")
	outputPath := flags.String("output", "", "SBOM output path")
	version := flags.String("version", "", "artifact version")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *moduleListPath == "" || *outputPath == "" || *version == "" {
		return errors.New("modules, output, and version are required")
	}
	root, err := os.OpenRoot(filepath.Dir(*moduleListPath))
	if err != nil {
		return fmt.Errorf("open module list root: %w", err)
	}
	defer func() {
		_ = root.Close()
	}()
	moduleList, err := root.Open(filepath.Base(*moduleListPath))
	if err != nil {
		return fmt.Errorf("read module list: %w", err)
	}
	dependencies, readErr := release.DependenciesFromGoListJSON(moduleList)
	closeErr := moduleList.Close()
	if readErr != nil || closeErr != nil {
		return fmt.Errorf("read module list: %w", errors.Join(readErr, closeErr))
	}
	sbom, err := release.GenerateSBOM("zedhub", *version, dependencies)
	if err != nil {
		return fmt.Errorf("generate SBOM: %w", err)
	}
	if err := os.WriteFile(*outputPath, sbom, 0o600); err != nil {
		return fmt.Errorf("write SBOM: %w", err)
	}
	return nil
}

func verifySBOMCmd(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("verify-sbom", stderr)
	sbomPath := flags.String("sbom", "", "SBOM JSON file")
	name := flags.String("name", "zedhub", "expected root component name")
	version := flags.String("version", "", "expected root component version")
	modulesPath := flags.String("modules", "", "optional JSON stream from go list -m -json all")
	allowUnknown := flags.Bool("allow-unknown", false, "allow unknown dependency licenses")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *sbomPath == "" || *version == "" {
		return errors.New("sbom and version are required")
	}
	sbomBytes, err := readBoundedFile(*sbomPath, 4<<20)
	if err != nil {
		return fmt.Errorf("read SBOM: %w", err)
	}
	opts := release.SBOMVerifyOptions{
		ExpectedName:         *name,
		ExpectedVersion:      *version,
		AllowUnknownLicenses: *allowUnknown,
	}
	if *modulesPath != "" {
		modBytes, err := readBoundedFile(*modulesPath, 16<<20)
		if err != nil {
			return fmt.Errorf("read module list: %w", err)
		}
		deps, err := release.DependenciesFromGoListJSON(bytes.NewReader(modBytes))
		if err != nil {
			return fmt.Errorf("parse module list: %w", err)
		}
		opts.ExpectedDependencies = deps
		opts.CheckDependencies = true
	}
	report, err := release.VerifySBOM(sbomBytes, opts)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "verified sbom: components=%d unknown_licenses=%d\n", report.ComponentCount, report.UnknownLicenses)
	return err
}

func selfTestCmd(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("self-test takes no arguments")
	}
	var out bytes.Buffer
	if err := runEd25519SelfTest(); err != nil {
		return err
	}
	fmt.Fprintln(&out, "release_self_test=ed25519_harness=passed")

	if err := runMetadataSelfTest(); err != nil {
		return err
	}
	fmt.Fprintln(&out, "release_self_test=metadata_and_sbom_harness=passed")

	if err := diag.ScanForSecretPatterns(bytes.NewReader(out.Bytes())); err != nil {
		return fmt.Errorf("self-test output failed secret scan: %w", err)
	}
	_, err := io.Copy(stdout, &out)
	return err
}

func runEd25519SelfTest() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	artifact := []byte("synthetic ed25519 release self-test artifact")
	sig, err := release.SignEd25519(artifact, priv)
	if err != nil {
		return err
	}
	verifier := release.Ed25519Verifier{PublicKey: pub}
	if err := verifier.Verify(context.Background(), bytes.NewReader(artifact), sig); err != nil {
		return fmt.Errorf("ed25519 valid artifact rejected: %w", err)
	}
	if err := verifier.Verify(context.Background(), bytes.NewReader(artifact), nil); !errors.Is(err, release.ErrInvalidSignature) {
		return fmt.Errorf("ed25519 unsigned artifact err = %v", err)
	}
	tampered := append([]byte(nil), artifact...)
	tampered[0] ^= 1
	if err := verifier.Verify(context.Background(), bytes.NewReader(tampered), sig); !errors.Is(err, release.ErrInvalidSignature) {
		return fmt.Errorf("ed25519 tampered artifact err = %v", err)
	}
	if err := (release.Ed25519Verifier{PublicKey: otherPub}).Verify(context.Background(), bytes.NewReader(artifact), sig); !errors.Is(err, release.ErrInvalidSignature) {
		return fmt.Errorf("ed25519 wrong key err = %v", err)
	}
	return nil
}

func runMetadataSelfTest() error {
	tmpDir, err := os.MkdirTemp("", "zedhub-release-selftest-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	artifactPath := filepath.Join(tmpDir, "zedhub-test-bin")
	if err := os.WriteFile(artifactPath, []byte("synthetic binary payload"), 0o600); err != nil {
		return err
	}
	checksumsPath := filepath.Join(tmpDir, "SHA256SUMS")
	if err := release.WriteChecksumsText(checksumsPath, []string{artifactPath}); err != nil {
		return err
	}
	if err := release.VerifyChecksumsFile(checksumsPath, []string{artifactPath}); err != nil {
		return fmt.Errorf("checksum verify failed: %w", err)
	}

	manifestPath := filepath.Join(tmpDir, "manifest.json")
	if err := manifestCmd([]string{
		"-artifact", artifactPath,
		"-revision", "0000000000000000000000000000000000000000",
		"-go-version", "go1.26.9",
		"-target", "linux-amd64",
		"-flags", "-trimpath,-buildvcs=false",
		"-output", manifestPath,
	}, io.Discard, io.Discard); err != nil {
		return fmt.Errorf("manifest generation failed: %w", err)
	}
	if err := release.VerifyManifest(manifestPath, artifactPath); err != nil {
		return fmt.Errorf("manifest verify failed: %w", err)
	}

	// Tamper artifact and verify both checksum and manifest fail closed.
	if err := os.WriteFile(artifactPath, []byte("tampered payload"), 0o600); err != nil {
		return err
	}
	if err := release.VerifyChecksumsFile(checksumsPath, []string{artifactPath}); err == nil {
		return errors.New("tampered checksum accepted")
	}
	if err := release.VerifyManifest(manifestPath, artifactPath); err == nil {
		return errors.New("tampered manifest artifact accepted")
	}

	// SBOM generation and verification (known vs unknown license).
	knownDir := filepath.Join(tmpDir, "mod-known")
	if err := os.Mkdir(knownDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(knownDir, "LICENSE"), []byte("SPDX-License-Identifier: Apache-2.0\n"), 0o600); err != nil {
		return err
	}
	type goListMod struct {
		Path    string `json:"Path"`
		Version string `json:"Version"`
		Dir     string `json:"Dir"`
		Main    bool   `json:"Main"`
	}
	var modStream bytes.Buffer
	for _, entry := range []goListMod{
		{Path: "github.com/zed378/zedhub", Main: true},
		{Path: "example.test/known", Version: "v1.0.0", Dir: knownDir},
	} {
		b, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		modStream.Write(b)
		modStream.WriteByte('\n')
	}
	deps, err := release.DependenciesFromGoListJSON(&modStream)
	if err != nil {
		return err
	}
	sbomBytes, err := release.GenerateSBOM("zedhub", "0.0.0-selftest", deps)
	if err != nil {
		return err
	}
	if _, err := release.VerifySBOM(sbomBytes, release.SBOMVerifyOptions{
		ExpectedName:         "zedhub",
		ExpectedVersion:      "0.0.0-selftest",
		ExpectedDependencies: deps,
		CheckDependencies:    true,
	}); err != nil {
		return fmt.Errorf("sbom verify failed: %w", err)
	}
	unknownSBOM, err := release.GenerateSBOM("zedhub", "0.0.0-selftest", []release.Dependency{
		{Name: "example.test/unknown", Version: "v0.1.0", License: "unknown"},
	})
	if err != nil {
		return err
	}
	if _, err := release.VerifySBOM(unknownSBOM, release.SBOMVerifyOptions{
		ExpectedName:    "zedhub",
		ExpectedVersion: "0.0.0-selftest",
	}); !errors.Is(err, release.ErrUnknownLicense) {
		return fmt.Errorf("unknown license SBOM err = %v", err)
	}
	return nil
}
