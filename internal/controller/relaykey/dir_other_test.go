//go:build !linux

package relaykey

import (
	"errors"
	"testing"
)

func TestDir_UnsupportedPlatform(t *testing.T) {
	if _, err := Open("keys", "db"); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Open err = %v, want ErrUnsupportedPlatform", err)
	}
	var d Dir
	var id [KeyIDSize]byte
	id[0] = 1
	if _, _, err := d.Generate(); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Generate err = %v, want ErrUnsupportedPlatform", err)
	}
	if _, err := d.Load(id); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Load err = %v, want ErrUnsupportedPlatform", err)
	}
	if err := d.Remove(id); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Remove err = %v, want ErrUnsupportedPlatform", err)
	}
	if _, _, err := d.List(); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("List err = %v, want ErrUnsupportedPlatform", err)
	}
}
