//go:build linux || darwin

package localclient

import (
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

func TestAgentAndCLIDefaultSocket(t *testing.T) {
	for _, agent := range []string{config.DefaultSocket, localapi.DefaultPath} {
		if DefaultSocket != agent {
			t.Fatalf("CLI uses %q, agent uses %q", DefaultSocket, agent)
		}
	}
}
