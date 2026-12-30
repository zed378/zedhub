//go:build linux

package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAB20_LinuxBootIDSource(t *testing.T) {
	if bootIDPath != "/proc/sys/kernel/random/boot_id" {
		t.Fatal("Linux boot source changed")
	}
	path := filepath.Join(t.TempDir(), "boot-id")
	s := &FileStore{bootPath: path}
	if _, err := s.CurrentBootID(); err == nil || err.Error() != "read linux boot_id" {
		t.Fatal("Linux boot read error changed")
	}
	const id = "aabbccdd-1234-4567-89ab-0123456789ab"
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := s.CurrentBootID()
	if err != nil || FormatUUIDBytes(got) != id {
		t.Fatal("Linux boot UUID format changed")
	}
	if err := os.WriteFile(path, []byte("AABBCCDD-1234-4567-89AB-0123456789AB"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CurrentBootID(); err == nil {
		t.Fatal("Linux boot UUID parser became permissive")
	}
}
