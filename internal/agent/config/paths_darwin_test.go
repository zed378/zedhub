//go:build darwin

package config

import "testing"

func TestDarwinDefaultPaths(t *testing.T) {
	if DefaultPath != "/Library/Application Support/Zedhub/agent.json" || DefaultStateDir != "/Library/Application Support/Zedhub/agent" {
		t.Fatal("macOS files are outside the configured Application Support directory")
	}
	if DefaultSocket != "/private/var/run/zedhub/agent.sock" {
		t.Fatal("macOS socket default traverses a symbolic link")
	}
}
