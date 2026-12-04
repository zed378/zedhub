//go:build linux

package keys

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestAB21_WireGuardPrivateKeyHandoffSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	first, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("create synthetic persisted identity")
	}
	want, err := first.WireGuardPrivateKey()
	if err != nil {
		t.Fatal("handoff initial key")
	}
	second, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("reload persisted identity")
	}
	got, err := second.WireGuardPrivateKey()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("restart changed the backend private key")
	}
}
