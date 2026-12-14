package filter

import "strings"

const (
	maxNFTVersionOutputBytes = 256
	// supportedNFTVersion is the sole nftables version pinned for Phase 1 (ADR-100).
	supportedNFTVersion = "1.1.6"
)

// parseNFTVersion accepts the nftables 1.1.6 version line and optional printable build metadata.
func parseNFTVersion(output []byte) error {
	if len(output) == 0 || len(output) > maxNFTVersionOutputBytes {
		return ErrUnsupportedNFTVersion
	}
	line := string(output)
	line = strings.TrimSuffix(line, "\n")
	if strings.ContainsAny(line, "\r\n\t") {
		return ErrUnsupportedNFTVersion
	}

	const supported = "nftables v" + supportedNFTVersion
	if line == supported {
		return nil
	}
	if !strings.HasPrefix(line, supported) {
		return ErrUnsupportedNFTVersion
	}
	metadata := strings.TrimPrefix(line, supported)
	if len(metadata) < 4 || !strings.HasPrefix(metadata, " (") || !strings.HasSuffix(metadata, ")") {
		return ErrUnsupportedNFTVersion
	}
	for i := 2; i < len(metadata)-1; i++ {
		if metadata[i] < 0x20 || metadata[i] > 0x7e {
			return ErrUnsupportedNFTVersion
		}
	}
	return nil
}
