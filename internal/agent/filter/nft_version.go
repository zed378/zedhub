package filter

import (
	"slices"
	"strings"
)

const maxNFTVersionOutputBytes = 256

// supportedNFTVersions is closed: a version enters it only with captured
// listings in testdata and a passed packet matrix (ADR-100, ADR-227). Version
// 1.0.9 is out because it reads full flow sets with every listing (PG-65).
var supportedNFTVersions = [...]string{"1.1.3", "1.1.6"}

func isSupportedNFTVersion(version string) bool {
	return slices.Contains(supportedNFTVersions[:], version)
}

// parseNFTVersion accepts the version line of a supported nftables version and
// optional printable build metadata.
func parseNFTVersion(output []byte) error {
	if len(output) == 0 || len(output) > maxNFTVersionOutputBytes {
		return ErrUnsupportedNFTVersion
	}
	line := string(output)
	line = strings.TrimSuffix(line, "\n")
	if strings.ContainsAny(line, "\r\n\t") {
		return ErrUnsupportedNFTVersion
	}

	rest, ok := strings.CutPrefix(line, "nftables v")
	version, metadata, hasMetadata := strings.Cut(rest, " ")
	if !ok || !isSupportedNFTVersion(version) {
		return ErrUnsupportedNFTVersion
	}
	if !hasMetadata {
		return nil
	}
	if len(metadata) < 3 || metadata[0] != '(' || metadata[len(metadata)-1] != ')' {
		return ErrUnsupportedNFTVersion
	}
	for i := 1; i < len(metadata)-1; i++ {
		if metadata[i] < 0x20 || metadata[i] > 0x7e {
			return ErrUnsupportedNFTVersion
		}
	}
	return nil
}
