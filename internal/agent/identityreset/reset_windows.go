//go:build windows

package identityreset

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

// Reset removes the enrollment, protected record and all private keys. The
// caller must hold agent.lock (ADR-111). It is safe to repeat after any failure.
//
// NTFS journals changes of names in order. A crash can therefore undo the last
// steps, but it cannot remove the marker and keep an earlier file.
func Reset(stateDir string) (result error) {
	dir, err := winfile.OpenState(stateDir, true)
	if err != nil {
		return ErrUnsafe
	}
	changed := false
	defer func() {
		if dir.Close() != nil && result == nil || result != nil && changed {
			result = ErrIncomplete
		}
	}()
	// Check every entry before the first change: a refusal keeps the identity.
	targets, err := findTargets(dir)
	if err != nil {
		return err
	}
	marked, err := checkEntry(dir, MarkerFileName)
	if err != nil {
		return err
	}
	if len(targets) == 0 && !marked {
		return nil
	}
	changed = true
	if !marked && dir.Write(tempPrefixes[1], MarkerFileName, []byte("reset\n"), false) != nil {
		return ErrIncomplete
	}
	for _, name := range append(targets, MarkerFileName) {
		if dir.Remove(name) != nil {
			return ErrIncomplete
		}
	}
	return nil
}

// Pending reports an interrupted reset. Any entry under the marker name counts,
// including an unsafe one, so the daemon fails closed.
func Pending(stateDir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(stateDir, MarkerFileName))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnsafe
	}
	return true, nil
}

func findTargets(dir *winfile.State) ([]string, error) {
	names, err := dir.Names(maxEntries)
	if err != nil {
		return nil, ErrUnsafe
	}
	candidates := identityFiles
	for _, name := range names {
		if isTemporary(name) {
			candidates = append(candidates[:len(candidates):len(candidates)], name)
		}
	}
	var targets []string
	for _, name := range candidates {
		exists, err := checkEntry(dir, name)
		if err != nil {
			return nil, err
		}
		if exists {
			targets = append(targets, name)
		}
	}
	return targets, nil
}

// checkEntry refuses links, directories and files that others can use (AB-20).
func checkEntry(dir *winfile.State, name string) (bool, error) {
	err := dir.Verify(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnsafe
	}
	return true, nil
}
