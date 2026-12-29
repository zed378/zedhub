//go:build windows

package keys

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func mustLoad(t *testing.T, path string) *Identity {
	t.Helper()
	i, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestWindowsIdentityPersists(t *testing.T) {
	path := winfile.UseForTest(t)
	first := mustLoad(t, path)
	if again := mustLoad(t, path); again.PublicKeys() != first.PublicKeys() {
		t.Fatal("the identity changed")
	}
	for _, name := range []string{machineFile, nodeFile, discoFile} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(path, name)
			if err := os.Rename(file, file+".away"); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadOrCreate(path); err == nil {
				t.Fatal("made a new identity over a part of the old one")
			}
			if err := os.Rename(file+".away", file); err != nil {
				t.Fatal(err)
			}
		})
	}
	mustLoad(t, path)
}

func TestWindowsRotation(t *testing.T) {
	path := winfile.UseForTest(t)
	old := mustLoad(t, path)
	if staged, err := NextStaged(path); staged || err != nil {
		t.Fatalf("staged=%v, %v", staged, err)
	}
	next, err := old.StageNext(path)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := old.StageNext(path)
	if err != nil || repeated.PublicKeys() != next.PublicKeys() {
		t.Fatalf("a retry offers other keys: %v", err)
	}
	if next.PublicKeys().Machine != old.PublicKeys().Machine || next.PublicKeys().Node == old.PublicKeys().Node || next.PublicKeys().Disco == old.PublicKeys().Disco {
		t.Fatal("wrong keys changed")
	}
	if got := mustLoad(t, path); got.PublicKeys() != old.PublicKeys() {
		t.Fatal("staged keys are used before the commit")
	}
	if err := CommitNext(path, old.PublicKeys().Node); err == nil {
		t.Fatal("committed another key")
	}
	if err := errors.Join(CommitNext(path, next.PublicKeys().Node), CommitNext(path, next.PublicKeys().Node)); err != nil {
		t.Fatal(err)
	}
	if got := mustLoad(t, path); got.PublicKeys() != next.PublicKeys() {
		t.Fatal("the committed keys are not used")
	}
	other, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.StageNext(path); err == nil {
		t.Fatal("staged for another machine")
	}
	if _, err := next.StageNext(path); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(DiscardNext(path), DiscardNext(path)); err != nil {
		t.Fatal(err)
	}
	if got := mustLoad(t, path); got.PublicKeys() != next.PublicKeys() {
		t.Fatal("discarding changed the identity")
	}
}

// A process can end at any point after keys.commit exists.
func TestWindowsRotationFinishesAfterCrash(t *testing.T) {
	for _, replaced := range [][]string{nil, {nodeFile}, {nodeFile, discoFile}} {
		path := winfile.UseForTest(t)
		old := mustLoad(t, path)
		next, err := old.StageNext(path)
		if err != nil {
			t.Fatal(err)
		}
		s, err := openStore(path)
		if err != nil {
			t.Fatal(err)
		}
		data, _, err := s.read(nextKeysFile)
		if err != nil {
			t.Fatal(err)
		}
		records := map[string][]byte{nodeFile: data[:nodeRecordSize], discoFile: data[nodeRecordSize:]}
		err = s.Rename(nextKeysFile, commitKeysFile)
		for _, name := range replaced {
			err = errors.Join(err, s.Write(keyTempPrefix, name, records[name], true))
		}
		s.close(&err)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := old.StageNext(path); err == nil {
			t.Fatal("staged over a commit")
		}
		if got := mustLoad(t, path); got.PublicKeys() != next.PublicKeys() {
			t.Fatalf("replaced %v: the commit was lost", replaced)
		}
		if left, err := os.ReadDir(path); err != nil || len(left) != 4 {
			t.Fatalf("replaced %v: %d entries, %v", replaced, len(left), err)
		}
	}
}

func TestAB21_WindowsErrorsHoldNoSecrets(t *testing.T) {
	path := winfile.UseForTest(t)
	mustLoad(t, path)
	file := filepath.Join(path, nodeFile)
	data, err := os.ReadFile(file) // #nosec G304 -- test folder.
	if err != nil {
		t.Fatal(err)
	}
	data[40] ^= 1
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadOrCreate(path)
	if err == nil {
		t.Fatal("accepted a damaged key")
	}
	if text := []byte(err.Error()); bytes.Contains(text, []byte(path)) || bytes.Contains(text, data[8:16]) {
		t.Fatalf("the error shows too much: %q", text)
	}
}
