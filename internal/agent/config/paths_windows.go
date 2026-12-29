//go:build windows

package config

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

var (
	// DefaultPath is the configuration used without --config (ADR-112).
	DefaultPath = programData("agent.json")
	// DefaultStateDir holds the identity and the state of the agent (ADR-218).
	DefaultStateDir = programData("agent")
)

// programData asks Windows, because a caller can change the environment. Without
// an answer the path is empty, and loading refuses it.
func programData(name string) string {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "Zedhub", name)
}
