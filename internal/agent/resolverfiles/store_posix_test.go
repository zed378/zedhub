//go:build linux || darwin

package resolverfiles

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func newTestStore(t *testing.T) (*Store, string, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	zoneDir := filepath.Join(root, "resolver")
	stateDir := filepath.Join(root, "state")
	s := &Store{
		zoneDir:  zoneDir,
		stateDir: stateDir,
		ownerUID: uint32(os.Geteuid()),
	}
	return s, zoneDir, stateDir
}

func statePath(stateDir string) string {
	return filepath.Join(stateDir, StateFileName)
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Base(path), err)
	}
	return data
}

func mustNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists (err=%v)", filepath.Base(path), err)
	}
}

func TestStoreAppliesAndRestores(t *testing.T) {
	s, zoneDir, stateDir := newTestStore(t)
	zones := []string{"corp.example", "zedhub.internal"}

	if intact, err := s.Intact(zones); err != nil || intact {
		t.Fatalf("Intact before Apply = (%v, %v), want (false, nil)", intact, err)
	}
	if err := s.Apply(zones); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, z := range zones {
		data := readFile(t, filepath.Join(zoneDir, z))
		if !Owned(data) {
			t.Fatalf("zone %s content not owned: %q", z, data)
		}
	}
	if intact, err := s.Intact(zones); err != nil || !intact {
		t.Fatalf("Intact after Apply = (%v, %v), want (true, nil)", intact, err)
	}

	raw := readFile(t, statePath(stateDir))
	got, err := DecodeState(raw)
	if err != nil {
		t.Fatalf("DecodeState: %v", err)
	}
	if len(got) != 2 || got[0].Zone != "corp.example" || got[1].Zone != "zedhub.internal" {
		t.Fatalf("recorded = %v", got)
	}

	removed, err := s.Restore()
	if err != nil || !removed {
		t.Fatalf("Restore = (%v, %v), want (true, nil)", removed, err)
	}
	for _, z := range zones {
		mustNotExist(t, filepath.Join(zoneDir, z))
	}
	mustNotExist(t, statePath(stateDir))
	// Restore must not remove the zone folder itself.
	if info, err := os.Stat(zoneDir); err != nil || !info.IsDir() {
		t.Fatalf("zoneDir missing after Restore: %v", err)
	}
	if intact, err := s.Intact(zones); err != nil || intact {
		t.Fatalf("Intact after Restore = (%v, %v), want (false, nil)", intact, err)
	}

	removed, err = s.Restore()
	if err != nil || removed {
		t.Fatalf("second Restore = (%v, %v), want (false, nil)", removed, err)
	}
}

func TestStoreApplyIsIdempotent(t *testing.T) {
	s, zoneDir, stateDir := newTestStore(t)
	zones := []string{"zedhub.internal", "corp.example"}

	if err := s.Apply(zones); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	zonePath := filepath.Join(zoneDir, "zedhub.internal")
	stPath := statePath(stateDir)
	zoneBefore, err := os.Stat(zonePath)
	if err != nil {
		t.Fatal(err)
	}
	stateBefore, err := os.Stat(stPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Apply([]string{"corp.example", "zedhub.internal"}); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	zoneAfter, err := os.Stat(zonePath)
	if err != nil {
		t.Fatal(err)
	}
	stateAfter, err := os.Stat(stPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(zoneBefore, zoneAfter) || !zoneBefore.ModTime().Equal(zoneAfter.ModTime()) {
		t.Fatalf("zone file was rewritten on identical Apply")
	}
	if !os.SameFile(stateBefore, stateAfter) || !stateBefore.ModTime().Equal(stateAfter.ModTime()) {
		t.Fatalf("state file was rewritten on identical Apply")
	}
}

func TestStoreChangesZones(t *testing.T) {
	s, zoneDir, stateDir := newTestStore(t)

	if err := s.Apply([]string{"a.example", "b.example"}); err != nil {
		t.Fatalf("Apply 1: %v", err)
	}
	if err := s.Apply([]string{"b.example", "c.example"}); err != nil {
		t.Fatalf("Apply 2: %v", err)
	}
	mustNotExist(t, filepath.Join(zoneDir, "a.example"))
	for _, z := range []string{"b.example", "c.example"} {
		if !Owned(readFile(t, filepath.Join(zoneDir, z))) {
			t.Fatalf("zone %s missing or not owned", z)
		}
	}
	got, err := DecodeState(readFile(t, statePath(stateDir)))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Zone != "b.example" || got[1].Zone != "c.example" {
		t.Fatalf("recorded = %v", got)
	}

	// Replacing a full MaxZones set must still succeed without unrecorded files.
	full1 := make([]string, MaxZones)
	full2 := make([]string, MaxZones)
	for i := range MaxZones {
		full1[i] = fmt.Sprintf("old%02d.example", i)
		full2[i] = fmt.Sprintf("new%02d.example", i)
	}
	if err := s.Apply(full1); err != nil {
		t.Fatalf("Apply full1: %v", err)
	}
	if err := s.Apply(full2); err != nil {
		t.Fatalf("Apply full2: %v", err)
	}
	mustNotExist(t, filepath.Join(zoneDir, "old00.example"))
	if !Owned(readFile(t, filepath.Join(zoneDir, "new00.example"))) {
		t.Fatal("new00.example missing or not owned")
	}
}

func TestAB17_StoreKeepsForeignFile(t *testing.T) {
	s, zoneDir, stateDir := newTestStore(t)
	if err := os.Mkdir(zoneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := []byte("nameserver 192.0.2.53\n")
	foreignPath := filepath.Join(zoneDir, "corp.example")
	if err := os.WriteFile(foreignPath, foreign, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := s.Apply([]string{"zedhub.internal", "corp.example"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("Apply = %v, want ErrConflict", err)
	}
	if !bytes.Equal(readFile(t, foreignPath), foreign) {
		t.Fatal("foreign file was modified")
	}
	mustNotExist(t, filepath.Join(zoneDir, "zedhub.internal"))
	mustNotExist(t, stateDir)
}

func TestAB17_StoreKeepsEditedFile(t *testing.T) {
	s, zoneDir, stateDir := newTestStore(t)
	if err := s.Apply([]string{"keep.example", "drop.example"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	edited := []byte("nameserver 198.51.100.53\n")
	editedPath := filepath.Join(zoneDir, "keep.example")
	if err := os.WriteFile(editedPath, edited, 0o644); err != nil {
		t.Fatal(err)
	}

	if intact, err := s.Intact([]string{"keep.example", "drop.example"}); err != nil || intact {
		t.Fatalf("Intact after edit = (%v, %v), want (false, nil)", intact, err)
	}
	removed, err := s.Restore()
	if !errors.Is(err, ErrModified) || !removed {
		t.Fatalf("Restore = (%v, %v), want (true, ErrModified)", removed, err)
	}
	if !bytes.Equal(readFile(t, editedPath), edited) {
		t.Fatal("edited file was modified or deleted")
	}
	mustNotExist(t, filepath.Join(zoneDir, "drop.example"))
	mustNotExist(t, statePath(stateDir))

	// A second restore sees no record and leaves the edited file alone.
	removed, err = s.Restore()
	if err != nil || removed {
		t.Fatalf("second Restore = (%v, %v), want (false, nil)", removed, err)
	}
	if !bytes.Equal(readFile(t, editedPath), edited) {
		t.Fatal("edited file changed on second Restore")
	}
}

func TestAB17_StoreRestoreAfterCrash(t *testing.T) {
	s, zoneDir, stateDir := newTestStore(t)
	if err := os.Mkdir(zoneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, content, err := Render("present.example")
	if err != nil {
		t.Fatal(err)
	}
	sum := Hash(content)
	stateBytes, err := EncodeState([]Entry{
		{Zone: "missing.example", SHA256: sum},
		{Zone: "present.example", SHA256: sum},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(stateDir), stateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zoneDir, "present.example"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	tempOurs := filepath.Join(zoneDir, ".zedhub-deadbeef")
	if err := os.WriteFile(tempOurs, content, 0o644); err != nil {
		t.Fatal(err)
	}
	tempEmpty := filepath.Join(zoneDir, ".zedhub-00000000")
	if err := os.WriteFile(tempEmpty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	tempForeign := filepath.Join(zoneDir, ".zedhub-foreign")
	foreign := []byte("nameserver 203.0.113.53\n")
	if err := os.WriteFile(tempForeign, foreign, 0o644); err != nil {
		t.Fatal(err)
	}

	removed, err := s.Restore()
	if err != nil || !removed {
		t.Fatalf("Restore = (%v, %v), want (true, nil)", removed, err)
	}
	mustNotExist(t, filepath.Join(zoneDir, "present.example"))
	mustNotExist(t, tempOurs)
	mustNotExist(t, tempEmpty)
	mustNotExist(t, statePath(stateDir))
	if !bytes.Equal(readFile(t, tempForeign), foreign) {
		t.Fatal("foreign temporary file was deleted")
	}
}

func TestAB20_StoreRefusesLinks(t *testing.T) {
	t.Run("zone_dir_symlink", func(t *testing.T) {
		s, zoneDir, _ := newTestStore(t)
		target := filepath.Join(filepath.Dir(zoneDir), "real-resolver")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, zoneDir); err != nil {
			t.Fatal(err)
		}
		if err := s.Apply([]string{"zedhub.internal"}); err == nil {
			t.Fatal("Apply accepted symlinked zone dir")
		}
		entries, err := os.ReadDir(target)
		if err != nil || len(entries) != 0 {
			t.Fatalf("symlink target changed: %v %v", entries, err)
		}
	})

	t.Run("zone_file_symlink", func(t *testing.T) {
		s, zoneDir, stateDir := newTestStore(t)
		if err := os.Mkdir(zoneDir, 0o755); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(filepath.Dir(zoneDir), "victim")
		_, content, err := Render("zedhub.internal")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(victim, content, 0o644); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(zoneDir, "zedhub.internal")
		if err := os.Symlink(victim, link); err != nil {
			t.Fatal(err)
		}
		if err := s.Apply([]string{"zedhub.internal"}); !errors.Is(err, ErrConflict) {
			t.Fatalf("Apply on symlinked zone file = %v, want ErrConflict", err)
		}
		mustNotExist(t, stateDir)
		if _, err := os.Lstat(link); err != nil {
			t.Fatalf("symlink was removed: %v", err)
		}
	})

	t.Run("state_file_symlink", func(t *testing.T) {
		s, zoneDir, stateDir := newTestStore(t)
		if err := os.Mkdir(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(filepath.Dir(stateDir), "victim-state")
		raw, err := EncodeState(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(victim, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, statePath(stateDir)); err != nil {
			t.Fatal(err)
		}
		if err := s.Apply([]string{"zedhub.internal"}); err == nil {
			t.Fatal("Apply accepted symlinked state file")
		}
		if _, err := s.Restore(); err == nil {
			t.Fatal("Restore accepted symlinked state file")
		}
		mustNotExist(t, zoneDir)
	})
}

func TestAB20_StoreRefusesOpenFolder(t *testing.T) {
	for _, perm := range []os.FileMode{0o775, 0o757, 0o777} {
		t.Run(fmt.Sprintf("%o", perm), func(t *testing.T) {
			s, zoneDir, stateDir := newTestStore(t)
			if err := os.Mkdir(zoneDir, perm); err != nil {
				t.Fatal(err)
			}
			// Chmod bypasses umask so the group/other write bits are actually set.
			if err := os.Chmod(zoneDir, perm); err != nil {
				t.Fatal(err)
			}
			if err := s.Apply([]string{"zedhub.internal"}); err == nil {
				t.Fatalf("Apply accepted zone dir mode %o", perm)
			}
			mustNotExist(t, stateDir)
		})
	}

	s, zoneDir, stateDir := newTestStore(t)
	if err := os.Mkdir(zoneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	s.ownerUID = uint32(os.Geteuid()) + 1
	if err := s.Apply([]string{"zedhub.internal"}); err == nil {
		t.Fatal("Apply accepted zone dir with wrong owner")
	}
	mustNotExist(t, stateDir)
}

func TestStoreRefusesDamagedState(t *testing.T) {
	s, zoneDir, stateDir := newTestStore(t)
	if err := os.Mkdir(zoneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(stateDir), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply([]string{"zedhub.internal"}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Apply = %v, want ErrInvalidState", err)
	}
	mustNotExist(t, filepath.Join(zoneDir, "zedhub.internal"))
	if _, err := s.Restore(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Restore = %v, want ErrInvalidState", err)
	}

	// Wrong mode on state file is refused.
	valid, err := EncodeState(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(stateDir), valid, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(statePath(stateDir), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply([]string{"zedhub.internal"}); err == nil {
		t.Fatal("Apply accepted state file mode 0644")
	}

	// Hard-linked state file is refused.
	if err := os.Chmod(statePath(stateDir), 0o600); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(stateDir, "hardlink")
	if err := os.Link(statePath(stateDir), hard); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply([]string{"zedhub.internal"}); err == nil {
		t.Fatal("Apply accepted hard-linked state file")
	}
}

func TestStoreFileModes(t *testing.T) {
	old := unix.Umask(0o077)
	t.Cleanup(func() { unix.Umask(old) })

	s, zoneDir, stateDir := newTestStore(t)
	if err := s.Apply([]string{"zedhub.internal"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	zoneDirInfo, err := os.Stat(zoneDir)
	if err != nil {
		t.Fatal(err)
	}
	if zoneDirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("zoneDir mode = %v, want 0755", zoneDirInfo.Mode().Perm())
	}
	zoneInfo, err := os.Stat(filepath.Join(zoneDir, "zedhub.internal"))
	if err != nil {
		t.Fatal(err)
	}
	if zoneInfo.Mode().Perm() != 0o644 {
		t.Fatalf("zone file mode = %v, want 0644", zoneInfo.Mode().Perm())
	}
	stateDirInfo, err := os.Stat(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if stateDirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("stateDir mode = %v, want 0700", stateDirInfo.Mode().Perm())
	}
	stateInfo, err := os.Stat(statePath(stateDir))
	if err != nil {
		t.Fatal(err)
	}
	if stateInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %v, want 0600", stateInfo.Mode().Perm())
	}
}

func TestAB21_StoreErrorsAreFixed(t *testing.T) {
	canaries := []string{
		"canary-zone.example",
		"CANARY_DIR",
		"CANARY_STATE_CONTENT",
		"CANARY_FOREIGN",
	}
	checkNoCanary := func(t *testing.T, label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error", label)
		}
		msg := err.Error()
		for _, c := range canaries {
			if strings.Contains(msg, c) {
				t.Fatalf("%s: error leaked canary %q: %q", label, c, msg)
			}
		}
	}

	s, zoneDir, stateDir := newTestStore(t)
	s.zoneDir = filepath.Join(filepath.Dir(zoneDir), "CANARY_DIR")
	s.stateDir = filepath.Join(filepath.Dir(stateDir), "CANARY_DIR-state")

	checkNoCanary(t, "bad_zone", s.Apply([]string{"~canary-zone.example"}))

	if err := os.Mkdir(s.zoneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.zoneDir, "canary-zone.example"), []byte("CANARY_FOREIGN"), 0o644); err != nil {
		t.Fatal(err)
	}
	checkNoCanary(t, "conflict", s.Apply([]string{"canary-zone.example"}))

	if err := os.Mkdir(s.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(s.stateDir), []byte("CANARY_STATE_CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkNoCanary(t, "damaged_state_apply", s.Apply([]string{"canary-zone.example"}))
	_, err := s.Restore()
	checkNoCanary(t, "damaged_state_restore", err)

	// Confirm foreign file and slices stayed intact.
	if !slices.Equal(readFile(t, filepath.Join(s.zoneDir, "canary-zone.example")), []byte("CANARY_FOREIGN")) {
		t.Fatal("foreign file changed")
	}
}
