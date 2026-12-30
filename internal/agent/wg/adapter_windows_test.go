//go:build windows

package wg

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDriverCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, wintunFile)
	if _, err := openVerified(path, "00"); !errors.Is(err, ErrDriver) {
		t.Fatalf("missing file = %v", err)
	}
	data := []byte("not a library")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])
	for name, want := range map[string]string{"other": hex.EncodeToString(make([]byte, 32)), "unknown architecture": ""} {
		if _, err := openVerified(path, want); !errors.Is(err, ErrDriver) {
			t.Errorf("%s = %v", name, err)
		}
	}
	f, err := openVerified(path, good)
	if err != nil {
		t.Fatal(err)
	}
	if os.WriteFile(path, []byte("changed"), 0o600) == nil || os.Remove(path) == nil || os.Rename(path, path+"x") == nil {
		t.Error("the checked file can change before it is loaded")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CheckDriver(); !errors.Is(err, ErrDriver) {
		t.Fatalf("CheckDriver without a library = %v", err)
	}
	if len(wintunSums["amd64"]) != 64 || len(wintunSums["arm64"]) != 64 {
		t.Fatal("no value for a supported architecture")
	}
}

func TestAdapterGUID(t *testing.T) {
	a, b := adapterGUID("zedhub0"), adapterGUID("zedhub1")
	if *a != *adapterGUID("zedhub0") || *a == *b || *a == (windows.GUID{}) {
		t.Fatal("the adapter identity must depend on the name only")
	}
}
