//go:build linux

package keys

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// AB-20: startup never repairs untrusted modes or changes existing records.
func TestStorageRejectsEveryPermissiveMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o755, 0o770} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, mode); err != nil {
				t.Fatal("create test directory")
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal("set test mode")
			}
			if _, err := LoadOrCreate(dir); err == nil {
				t.Fatal("permissive directory accepted")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal("rejected directory was modified")
			}
		})
	}
	for _, name := range []string{machineFile, nodeFile, discoFile} {
		for _, mode := range []os.FileMode{0o644, 0o640, 0o660} {
			t.Run(name+mode.String(), func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "state")
				if _, err := LoadOrCreate(dir); err != nil {
					t.Fatal("create test identity")
				}
				path := filepath.Join(dir, name)
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal("read synthetic record")
				}
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal("set test mode")
				}
				if _, err := LoadOrCreate(dir); err == nil {
					t.Fatal("permissive record accepted")
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("rejected record was modified")
				}
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != mode {
					t.Fatal("rejected mode was repaired")
				}
			})
		}
	}
}

// P1-02: a competing destination must survive even at the publish boundary.
func TestAtomicWriteDoesNotOverwriteExistingKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal("create test identity")
	}
	path := filepath.Join(dir, machineFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("read synthetic record")
	}
	fd, err := openStateDirectory(dir)
	if err != nil {
		t.Fatal("open test directory")
	}
	t.Cleanup(func() {
		if err := syscall.Close(fd); err != nil {
			t.Error("close test descriptor")
		}
	})
	if err := writeAtomicAt(fd, machineFile, []byte("synthetic competing record")); err == nil {
		t.Fatal("existing key overwritten")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing key changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatal("atomic write left temporary files")
	}
}

func TestStorageRejectsSpecialFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal("create test directory")
	}
	if err := syscall.Mkfifo(filepath.Join(dir, machineFile), 0o600); err != nil {
		t.Fatal("create FIFO test entry")
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("FIFO accepted")
	}
}

// ADR-038: restart ignores an unpromoted owner-only file from an interrupted write.
func TestStoragePreservesIdentityWithUncommittedTemp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	first, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("create synthetic identity")
	}
	temp := filepath.Join(dir, ".zedhub-key-interrupted.tmp")
	if err := os.WriteFile(temp, []byte("incomplete synthetic record"), 0o600); err != nil {
		t.Fatal("simulate uncommitted temporary file")
	}
	second, err := LoadOrCreate(dir)
	if err != nil || first.PublicKeys() != second.PublicKeys() {
		t.Fatal("uncommitted temporary file changed identity")
	}
	if !first.NodeKeyCreatedAt().Equal(second.NodeKeyCreatedAt()) || !first.NodeKeyExpiresAt().Equal(second.NodeKeyExpiresAt()) {
		t.Fatal("uncommitted write changed validity metadata")
	}
}

func TestKeyRecordCodecRoundTripAndCorruption(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	machine, node, disco, err := identity.records()
	if err != nil {
		t.Fatal("encode synthetic records")
	}
	decoded, err := identityFromRecords(machine, node, disco)
	if err != nil || decoded.PublicKeys() != identity.PublicKeys() {
		t.Fatal("codec round trip failed")
	}
	for _, index := range []int{0, 5, 6, 7, 8, 40, 72, 80} {
		bad := bytes.Clone(node)
		if index >= 72 {
			binary.BigEndian.PutUint64(bad[index:index+8], math.MaxUint64)
		} else {
			bad[index] ^= 0xff
		}
		if _, err := identityFromRecords(machine, bad, disco); err == nil {
			t.Fatal("corrupt record accepted")
		}
	}
	for _, name := range []string{machineFile, nodeFile, discoFile} {
		dir := filepath.Join(t.TempDir(), "state")
		if _, err := LoadOrCreate(dir); err != nil {
			t.Fatal("create test identity")
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal("remove test record")
		}
		if _, err := LoadOrCreate(dir); err == nil {
			t.Fatal("incomplete identity replaced")
		}
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatal("missing key regenerated")
		}
	}
}

// AB-20: ownership validation must reject foreign UIDs even for root.
func TestKeyStatRejectsForeignOwner(t *testing.T) {
	uid := os.Geteuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		t.Fatal("invalid effective UID")
	}
	foreign := uint32(uid) ^ 1
	stat := unix.Stat_t{Mode: unix.S_IFREG | 0o600, Uid: foreign, Nlink: 1}
	if validKeyFileStat(&stat) {
		t.Fatal("foreign owner accepted")
	}
}

func FuzzKeyRecords(f *testing.F) {
	identity, err := Generate()
	if err != nil {
		f.Fatal("generate synthetic identity")
	}
	machine, node, disco, err := identity.records()
	if err != nil {
		f.Fatal("encode synthetic records")
	}
	f.Add(machine, node, disco)
	f.Add([]byte("ZH"), []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, m, n, d []byte) {
		if len(m)+len(n)+len(d) > 3*maxKeyFileBytes {
			return
		}
		parsed, err := identityFromRecords(m, n, d)
		if err != nil {
			return
		}
		m2, n2, d2, err := parsed.records()
		if err != nil || !bytes.Equal(m, m2) || !bytes.Equal(n, n2) || !bytes.Equal(d, d2) {
			t.Fatal("accepted record did not round trip")
		}
	})
}
