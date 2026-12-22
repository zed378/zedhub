//go:build linux

package relaykey

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/relaytoken"
)

func setupTestDir(t *testing.T) (keyDir, dbDir string, uid uint32) {
	t.Helper()
	base := t.TempDir()
	dbDir = filepath.Join(base, "db")
	keyDir = filepath.Join(base, "keys")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("MkdirAll dbDir: %v", err)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("MkdirAll keyDir: %v", err)
	}
	return keyDir, dbDir, uint32(os.Geteuid())
}

func seedKeyID(seed [SeedSize]byte) [KeyIDSize]byte {
	priv := ed25519.NewKeyFromSeed(seed[:])
	var pub [PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	clear(priv)
	return relaytoken.KeyID(pub)
}

func TestDir_GenerateLoadListRemove(t *testing.T) {
	keyDir, dbDir, uid := setupTestDir(t)
	d, err := openWithOwner(keyDir, dbDir, uid)
	if err != nil {
		t.Fatalf("openWithOwner: %v", err)
	}

	k, id, err := d.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	gotID, ok := k.KeyID()
	if !ok || gotID != id {
		t.Fatalf("generated KeyID mismatch")
	}
	wantPub, _ := k.PublicKey()

	// File must be 0600 and exact SeedSize.
	info, err := os.Lstat(filepath.Join(keyDir, FileName(id)))
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() != SeedSize {
		t.Fatalf("unexpected file mode/size: %o / %d", info.Mode().Perm(), info.Size())
	}

	loaded, err := d.Load(id)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	loadedPub, ok := loaded.PublicKey()
	if !ok || loadedPub != wantPub {
		t.Fatalf("loaded public key mismatch")
	}

	// List returns the key_id and ignores unexpected files while counting them.
	if err := os.WriteFile(filepath.Join(keyDir, "unexpected.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "0123456789ABCDEF.key"), []byte("x"), 0o600); err != nil { // gitleaks:allow -- synthetic file name.
		t.Fatal(err)
	}
	ids, unexpected, err := d.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ids) != 1 || ids[0] != id || unexpected != 2 {
		t.Fatalf("List = (%x, %d), want ([%x], 2)", ids, unexpected, id)
	}

	// Remove deletes the file; removing again is not an error.
	if err := d.Remove(id); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := d.Remove(id); err != nil {
		t.Fatalf("Remove missing: %v", err)
	}
	if _, err := d.Load(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load after Remove err = %v, want ErrNotFound", err)
	}
}

func TestDir_CustodyRejections(t *testing.T) {
	keyDir, dbDir, uid := setupTestDir(t)
	d, err := openWithOwner(keyDir, dbDir, uid)
	if err != nil {
		t.Fatalf("openWithOwner: %v", err)
	}

	// Symlink directory refused.
	symDir := filepath.Join(filepath.Dir(keyDir), "keys-link")
	if err := os.Symlink(keyDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := openWithOwner(symDir, dbDir, uid); !errors.Is(err, ErrInvalidDir) {
		t.Fatalf("symlink dir err = %v, want ErrInvalidDir", err)
	}

	// Permissive directory mode refused.
	badDir := filepath.Join(filepath.Dir(keyDir), "keys-0755")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openWithOwner(badDir, dbDir, uid); !errors.Is(err, ErrInvalidDir) {
		t.Fatalf("0755 dir err = %v, want ErrInvalidDir", err)
	}

	// Wrong owner UID refused.
	if _, err := openWithOwner(keyDir, dbDir, uid+1); !errors.Is(err, ErrInvalidDir) {
		t.Fatalf("wrong owner dir err = %v, want ErrInvalidDir", err)
	}

	// Directory inside dbDir refused.
	nested := filepath.Join(dbDir, "keys")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := openWithOwner(nested, dbDir, uid); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("dir inside dbDir err = %v, want ErrInvalidConfig", err)
	}

	// Symlink key file refused.
	seed1 := syntheticSeed(0x31)
	id1 := seedKeyID(seed1)
	target := filepath.Join(dbDir, "external.key")
	if err := os.WriteFile(target, seed1[:], 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(keyDir, FileName(id1))
	if err := os.Symlink(target, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load(id1); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("symlink file err = %v, want ErrInvalidFile", err)
	}
	_ = os.Remove(symFile)

	// Hardlink (nlink > 1) refused.
	seed2 := syntheticSeed(0x41)
	id2 := seedKeyID(seed2)
	hardPath := filepath.Join(keyDir, FileName(id2))
	if err := os.WriteFile(hardPath, seed2[:], 0o600); err != nil {
		t.Fatal(err)
	}
	otherLink := filepath.Join(keyDir, "hardlink.copy")
	if err := os.Link(hardPath, otherLink); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load(id2); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("hardlink err = %v, want ErrInvalidFile", err)
	}
	_ = os.Remove(otherLink)

	// Wrong file mode (0644) refused.
	if err := os.Chmod(hardPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load(id2); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("0644 file err = %v, want ErrInvalidFile", err)
	}
	_ = os.Remove(hardPath)

	// Wrong file size (31 and 33 bytes) refused.
	seed3 := syntheticSeed(0x51)
	id3 := seedKeyID(seed3)
	sizePath := filepath.Join(keyDir, FileName(id3))
	if err := os.WriteFile(sizePath, seed3[:31], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load(id3); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("31-byte file err = %v, want ErrInvalidFile", err)
	}
	longer := append(append([]byte(nil), seed3[:]...), 0x00)
	if err := os.WriteFile(sizePath, longer, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load(id3); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("33-byte file err = %v, want ErrInvalidFile", err)
	}
	_ = os.Remove(sizePath)

	// Wrong name (derived key_id differs from filename) refused.
	seed4 := syntheticSeed(0x61)
	id4 := seedKeyID(seed4)
	wrongID := id4
	wrongID[0] ^= 0xff
	wrongNamePath := filepath.Join(keyDir, FileName(wrongID))
	if err := os.WriteFile(wrongNamePath, seed4[:], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load(wrongID); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("wrong name err = %v, want ErrKeyIDMismatch", err)
	}
}

func TestDir_GenerateDoesNotReplaceExisting(t *testing.T) {
	keyDir, dbDir, uid := setupTestDir(t)
	d, err := openWithOwner(keyDir, dbDir, uid)
	if err != nil {
		t.Fatalf("openWithOwner: %v", err)
	}

	seed := syntheticSeed(0x71)
	id := seedKeyID(seed)
	sentinel := make([]byte, SeedSize)
	for i := range sentinel {
		sentinel[i] = 0xaa
	}
	existingPath := filepath.Join(keyDir, FileName(id))
	if err := os.WriteFile(existingPath, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := d.generateWithSeed(seed, nil); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("generate over existing err = %v, want ErrKeyExists", err)
	}
	after, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(sentinel) {
		t.Fatalf("existing key file was overwritten")
	}
	_, unexpected, err := d.List()
	if err != nil || unexpected != 0 {
		t.Fatalf("temp file leaked after EEXIST: unexpected=%d err=%v", unexpected, err)
	}
}

func TestDir_InterruptedWriteLeavesIgnoredTempFile(t *testing.T) {
	keyDir, dbDir, uid := setupTestDir(t)
	d, err := openWithOwner(keyDir, dbDir, uid)
	if err != nil {
		t.Fatalf("openWithOwner: %v", err)
	}

	seed := syntheticSeed(0x81)
	id := seedKeyID(seed)
	var leftTemp string
	hook := func(_ int, tmpName string) error {
		leftTemp = tmpName
		return errors.New("simulated crash before publish")
	}
	if _, _, err := d.generateWithSeed(seed, hook); !errors.Is(err, ErrIO) {
		t.Fatalf("interrupted generate err = %v, want ErrIO", err)
	}
	if leftTemp == "" {
		t.Fatalf("expected temporary file name to be captured")
	}
	if _, err := os.Lstat(filepath.Join(keyDir, leftTemp)); err != nil {
		t.Fatalf("expected leftover temp file on disk: %v", err)
	}
	if _, err := d.Load(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unpublished key should not exist: %v", err)
	}
	ids, unexpected, err := d.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ids) != 0 || unexpected != 1 {
		t.Fatalf("List after interrupted write = (%x, %d), want ([], 1)", ids, unexpected)
	}
}
