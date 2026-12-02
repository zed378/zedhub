// Command release-tools contains developer-only release integrity utilities for P0-09.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/zerohub/zerohub/internal/release"
)

func main() {
	if len(os.Args) < 2 {
		fatal("usage: release-tools verify|sbom [flags]")
	}
	switch os.Args[1] {
	case "verify":
		verify(os.Args[2:])
	case "sbom":
		writeSBOM(os.Args[2:])
	default:
		fatal("unknown release-tools command")
	}
}

func verify(args []string) {
	flags := flag.NewFlagSet("verify", flag.ExitOnError)
	artifactPath := flags.String("artifact", "", "artifact file")
	signaturePath := flags.String("signature", "", "raw Ed25519 signature file")
	publicKeyHex := flags.String("public-key-hex", "", "expected disposable Ed25519 public key")
	_ = flags.Parse(args)
	if *artifactPath == "" || *signaturePath == "" || *publicKeyHex == "" {
		fatal("artifact, signature, and public-key-hex are required")
	}
	artifact, err := os.ReadFile(*artifactPath)
	if err != nil {
		fatal("read artifact: %v", err)
	}
	signature, err := os.ReadFile(*signaturePath)
	if err != nil {
		fatal("read signature: %v", err)
	}
	publicKey, err := hex.DecodeString(*publicKeyHex)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		fatal("public-key-hex must encode one Ed25519 public key")
	}
	if err := release.VerifyEd25519(artifact, signature, ed25519.PublicKey(publicKey)); err != nil {
		fatal("verification failed")
	}
	fmt.Println("verified test artifact")
}

func writeSBOM(args []string) {
	flags := flag.NewFlagSet("sbom", flag.ExitOnError)
	moduleListPath := flags.String("modules", "", "JSON stream from go list -m -json all")
	outputPath := flags.String("output", "", "SBOM output path")
	version := flags.String("version", "", "artifact version")
	_ = flags.Parse(args)
	if *moduleListPath == "" || *outputPath == "" || *version == "" {
		fatal("modules, output, and version are required")
	}
	moduleList, err := os.Open(*moduleListPath)
	if err != nil {
		fatal("read module list: %v", err)
	}
	dependencies, readErr := release.DependenciesFromGoListJSON(moduleList)
	closeErr := moduleList.Close()
	if readErr != nil || closeErr != nil {
		fatal("read module list: %v", errors.Join(readErr, closeErr))
	}
	sbom, err := release.GenerateSBOM("zerohub", *version, dependencies)
	if err != nil {
		fatal("generate SBOM: %v", err)
	}
	if err := os.WriteFile(*outputPath, sbom, 0o600); err != nil {
		fatal("write SBOM: %v", err)
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
