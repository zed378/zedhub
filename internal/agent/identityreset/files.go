//go:build linux || windows || darwin

package identityreset

import (
	"strings"

	"github.com/zed378/zedhub/internal/agent/identity"
)

// maxEntries bounds the directory scan (initial value). The agent itself keeps
// fewer than ten files here.
const maxEntries = 4096

// identityFiles lists the enrollment before the rotation files and active keys.
// Only the marker protects an interrupted reset; a filesystem may reorder
// removals between two syncs.
var identityFiles = []string{
	identity.FileName, identity.PendingFileName,
	"install.state", "install-state.hmac.key",
	"keys.next", "keys.commit",
	"machine.key", "node.key", "disco.key",
}

// tempPrefixes name interrupted atomic writes. A key temporary can hold a
// complete private key, so it must not outlive the reset (ADR-038).
var tempPrefixes = []string{".zedhub-key-", ".identity-", ".install-state-", ".zedhub-dns-"}

func isTemporary(name string) bool {
	if !strings.HasSuffix(name, ".tmp") {
		return false
	}
	for _, prefix := range tempPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
