//go:build linux

package keys

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func assertIdentityEqual(t *testing.T, want, got *Identity, msg string) {
	t.Helper()
	wp, gp := want.PublicKeys(), got.PublicKeys()
	if !bytes.Equal(wp.Machine[:], gp.Machine[:]) || !bytes.Equal(wp.Node[:], gp.Node[:]) || !bytes.Equal(wp.Disco[:], gp.Disco[:]) {
		t.Fatalf("%s: public keys differ", msg)
	}
	if !want.NodeKeyCreatedAt().Equal(got.NodeKeyCreatedAt()) || !want.NodeKeyExpiresAt().Equal(got.NodeKeyExpiresAt()) {
		t.Fatalf("%s: node-key validity metadata differs", msg)
	}
}

func makeRotationRecords(t *testing.T, base *Identity) (*Identity, []byte, []byte, []byte) {
	t.Helper()
	next, err := generateNextIdentity(base)
	if err != nil {
		t.Fatal("generate rotation identity")
	}
	_, nodeRec, discoRec, err := next.records()
	if err != nil {
		t.Fatal("encode rotation records")
	}
	staged := make([]byte, 0, stagedKeysSize)
	staged = append(staged, nodeRec...)
	staged = append(staged, discoRec...)
	return next, nodeRec, discoRec, staged
}

func writeFixtureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write fixture file: %v", err)
	}
}

func fileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err == nil {
		return true
	}
	if os.IsNotExist(err) {
		return false
	}
	t.Fatalf("lstat fixture file: %v", err)
	return false
}

func TestStageCommitAndRepeat(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	old, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("initial key creation failed")
	}
	first, err := old.StageNext(dir)
	if err != nil {
		t.Fatal("first StageNext failed")
	}
	second, err := old.StageNext(dir)
	if err != nil {
		t.Fatal("second StageNext failed")
	}
	assertIdentityEqual(t, first, second, "repeated StageNext")

	oldPub, nextPub := old.PublicKeys(), first.PublicKeys()
	if oldPub.Machine != nextPub.Machine {
		t.Fatal("StageNext changed the machine key")
	}
	if oldPub.Node == nextPub.Node || oldPub.Disco == nextPub.Disco {
		t.Fatal("StageNext did not generate new node and disco keys")
	}
	info, err := os.Stat(filepath.Join(dir, nextKeysFile))
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != stagedKeysSize {
		t.Fatal("keys.next has wrong mode or size")
	}

	// LoadOrCreate ignores keys.next and keeps returning the active identity.
	active, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("LoadOrCreate with keys.next failed")
	}
	assertIdentityEqual(t, old, active, "LoadOrCreate with keys.next")
	if !fileExists(t, filepath.Join(dir, nextKeysFile)) {
		t.Fatal("LoadOrCreate removed keys.next")
	}

	if err := CommitNext(dir, nextPub.Node); err != nil {
		t.Fatal("CommitNext failed")
	}
	if fileExists(t, filepath.Join(dir, nextKeysFile)) || fileExists(t, filepath.Join(dir, commitKeysFile)) {
		t.Fatal("CommitNext left rotation files behind")
	}
	loaded, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("LoadOrCreate after commit failed")
	}
	assertIdentityEqual(t, first, loaded, "LoadOrCreate after commit")

	// Repeating CommitNext after success is a no-op.
	if err := CommitNext(dir, nextPub.Node); err != nil {
		t.Fatal("second CommitNext failed")
	}
	loadedAgain, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("LoadOrCreate after repeated commit failed")
	}
	assertIdentityEqual(t, first, loadedAgain, "LoadOrCreate after repeated commit")

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatal("rotation left unexpected files in state directory")
	}
}

func TestCommitNextWrongPublicKeyChangesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	old, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("initial key creation failed")
	}
	staged, err := old.StageNext(dir)
	if err != nil {
		t.Fatal("StageNext failed")
	}
	nextBytes, err := os.ReadFile(filepath.Join(dir, nextKeysFile))
	if err != nil {
		t.Fatal("read keys.next failed")
	}
	err = CommitNext(dir, old.PublicKeys().Node)
	if err == nil {
		t.Fatal("CommitNext accepted wrong node public key")
	}
	assertNoPrivateBytes(t, old, err.Error())
	assertNoPrivateBytes(t, staged, err.Error())

	if fileExists(t, filepath.Join(dir, commitKeysFile)) {
		t.Fatal("rejected CommitNext created keys.commit")
	}
	gotNext, err := os.ReadFile(filepath.Join(dir, nextKeysFile))
	if err != nil || !bytes.Equal(nextBytes, gotNext) {
		t.Fatal("rejected CommitNext changed keys.next")
	}
	loaded, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("LoadOrCreate after rejected commit failed")
	}
	assertIdentityEqual(t, old, loaded, "LoadOrCreate after rejected commit")
}

func TestRotationCrashRecovery(t *testing.T) {
	t.Run("only keys.next", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		old, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("initial key creation failed")
		}
		_, _, _, staged := makeRotationRecords(t, old)
		writeFixtureFile(t, filepath.Join(dir, nextKeysFile), staged)

		loaded, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("LoadOrCreate failed")
		}
		assertIdentityEqual(t, old, loaded, "only keys.next")
		if !fileExists(t, filepath.Join(dir, nextKeysFile)) {
			t.Fatal("LoadOrCreate removed keys.next")
		}
	})

	t.Run("keys.commit with both old files", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		old, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("initial key creation failed")
		}
		next, _, _, staged := makeRotationRecords(t, old)
		writeFixtureFile(t, filepath.Join(dir, commitKeysFile), staged)

		loaded, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("LoadOrCreate failed")
		}
		assertIdentityEqual(t, next, loaded, "keys.commit with both old files")
		if fileExists(t, filepath.Join(dir, commitKeysFile)) {
			t.Fatal("keys.commit remained after LoadOrCreate")
		}
	})

	t.Run("keys.commit with node new and disco old", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		old, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("initial key creation failed")
		}
		next, nodeRec, _, staged := makeRotationRecords(t, old)
		writeFixtureFile(t, filepath.Join(dir, nodeFile), nodeRec)
		writeFixtureFile(t, filepath.Join(dir, commitKeysFile), staged)

		loaded, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("LoadOrCreate failed")
		}
		assertIdentityEqual(t, next, loaded, "keys.commit with node new and disco old")
		if fileExists(t, filepath.Join(dir, commitKeysFile)) {
			t.Fatal("keys.commit remained after LoadOrCreate")
		}
	})

	t.Run("keys.commit with both new", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		old, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("initial key creation failed")
		}
		next, nodeRec, discoRec, staged := makeRotationRecords(t, old)
		writeFixtureFile(t, filepath.Join(dir, nodeFile), nodeRec)
		writeFixtureFile(t, filepath.Join(dir, discoFile), discoRec)
		writeFixtureFile(t, filepath.Join(dir, commitKeysFile), staged)

		loaded, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal("LoadOrCreate failed")
		}
		assertIdentityEqual(t, next, loaded, "keys.commit with both new")
		if fileExists(t, filepath.Join(dir, commitKeysFile)) {
			t.Fatal("keys.commit remained after LoadOrCreate")
		}
	})

	for _, name := range []string{nextKeysFile, commitKeysFile} {
		t.Run("without machine.key: "+name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal("create state directory")
			}
			base, err := Generate()
			if err != nil {
				t.Fatal("generate base identity")
			}
			_, _, _, staged := makeRotationRecords(t, base)
			target := filepath.Join(dir, name)
			writeFixtureFile(t, target, staged)

			if _, err := LoadOrCreate(dir); err == nil {
				t.Fatalf("LoadOrCreate accepted %s without machine.key", name)
			}
			if !fileExists(t, target) {
				t.Fatalf("LoadOrCreate removed %s on incomplete identity", name)
			}
		})
	}
}

func TestDiscardNext(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	old, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("initial key creation failed")
	}
	if err := DiscardNext(dir); err != nil {
		t.Fatal("DiscardNext on missing file failed")
	}
	first, err := old.StageNext(dir)
	if err != nil {
		t.Fatal("StageNext failed")
	}
	_, _, _, commitData := makeRotationRecords(t, old)
	commitPath := filepath.Join(dir, commitKeysFile)
	writeFixtureFile(t, commitPath, commitData)

	if err := DiscardNext(dir); err != nil {
		t.Fatal("DiscardNext failed")
	}
	if fileExists(t, filepath.Join(dir, nextKeysFile)) {
		t.Fatal("DiscardNext did not remove keys.next")
	}
	gotCommit, err := os.ReadFile(commitPath)
	if err != nil || !bytes.Equal(commitData, gotCommit) {
		t.Fatal("DiscardNext altered keys.commit")
	}
	// Remove synthetic keys.commit before verifying old keys stayed intact and a fresh stage works.
	if err := os.Remove(commitPath); err != nil {
		t.Fatal("remove test keys.commit")
	}
	loaded, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("LoadOrCreate after DiscardNext failed")
	}
	assertIdentityEqual(t, old, loaded, "LoadOrCreate after DiscardNext")

	second, err := old.StageNext(dir)
	if err != nil {
		t.Fatal("StageNext after DiscardNext failed")
	}
	if first.PublicKeys().Node == second.PublicKeys().Node {
		t.Fatal("StageNext after DiscardNext reused discarded key")
	}
}

func TestWriteAtomicAtRefusesReplacement(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	old, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("initial key creation failed")
	}
	_, nodeRec, _, _ := makeRotationRecords(t, old)
	dirFD, err := openLockedStateDirectory(dir)
	if err != nil {
		t.Fatal("open state directory")
	}
	defer func() { _ = syscall.Close(dirFD) }()
	if err := writeAtomicAt(dirFD, nodeFile, nodeRec); err == nil {
		t.Fatal("writeAtomicAt replaced an existing file")
	}
}

func TestAB20_KeyRotationStagingPermissions(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, dir string, staged []byte) (extra string)
	}{
		{
			name: "wrong mode",
			plant: func(t *testing.T, dir string, staged []byte) string {
				target := filepath.Join(dir, commitKeysFile)
				writeFixtureFile(t, target, staged)
				if err := os.Chmod(target, 0o644); err != nil { // #nosec G302 -- AB-20 unsafe fixture.
					t.Fatal("chmod fixture")
				}
				return ""
			},
		},
		{
			name: "symlink",
			plant: func(t *testing.T, dir string, staged []byte) string {
				realFile := filepath.Join(t.TempDir(), "real.commit")
				writeFixtureFile(t, realFile, staged)
				if err := os.Symlink(realFile, filepath.Join(dir, commitKeysFile)); err != nil {
					t.Fatal("symlink fixture")
				}
				return realFile
			},
		},
		{
			name: "hard link",
			plant: func(t *testing.T, dir string, staged []byte) string {
				target := filepath.Join(dir, commitKeysFile)
				extra := filepath.Join(dir, "copy.commit")
				writeFixtureFile(t, target, staged)
				if err := os.Link(target, extra); err != nil {
					t.Fatal("hard link fixture")
				}
				return extra
			},
		},
		{
			name: "truncated",
			plant: func(t *testing.T, dir string, staged []byte) string {
				writeFixtureFile(t, filepath.Join(dir, commitKeysFile), staged[:nodeRecordSize-1])
				return ""
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			old, err := LoadOrCreate(dir)
			if err != nil {
				t.Fatal("initial key creation failed")
			}
			next, _, _, staged := makeRotationRecords(t, old)
			extra := tc.plant(t, dir, staged)
			commitPath := filepath.Join(dir, commitKeysFile)

			if _, err := LoadOrCreate(dir); err == nil {
				t.Fatal("LoadOrCreate accepted unsafe keys.commit")
			} else {
				assertNoPrivateBytes(t, old, err.Error())
				assertNoPrivateBytes(t, next, err.Error())
			}
			if err := CommitNext(dir, next.PublicKeys().Node); err == nil {
				t.Fatal("CommitNext accepted unsafe keys.commit")
			} else {
				assertNoPrivateBytes(t, old, err.Error())
				assertNoPrivateBytes(t, next, err.Error())
			}
			if !fileExists(t, commitPath) {
				t.Fatal("refusal deleted keys.commit")
			}
			if extra != "" && !fileExists(t, extra) {
				t.Fatal("refusal deleted linked target")
			}
			// Active keys must stay at the old records.
			oldNode, err := os.ReadFile(filepath.Join(dir, nodeFile))
			if err != nil {
				t.Fatal("read node.key")
			}
			_, wantNode, _, err := old.records()
			if err != nil || !bytes.Equal(wantNode, oldNode) {
				t.Fatal("refusal altered node.key")
			}
		})
	}
}
