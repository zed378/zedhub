package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// AB-04, P1-13: reject oversized bundles without consuming the entire source.
func TestAB04_LoadPoolReadBound(t *testing.T) {
	r := bytes.NewReader(bytes.Repeat([]byte{'\n'}, 2<<20))
	if pool, err := loadPoolReader(r); err == nil || pool != nil {
		t.Fatal("oversized CA accepted")
	}
	if read := (2 << 20) - r.Len(); read > (1<<20)+1 {
		t.Fatalf("CA reader consumed %d bytes", read)
	}
}

// AB-04, P1-13: even valid PEM must not bypass the CA file byte budget.
func TestAB04_LoadPoolByteLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := writeTLS(path, filepath.Join(dir, "key.pem"), "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1 << 20, (1 << 20) + 1} {
		data := append([]byte(nil), cert...)
		for len(data) < size {
			data = append(data, '\n')
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		pool, err := loadPool(path)
		if size == 1<<20 && (err != nil || pool == nil) {
			t.Fatal("CA at byte limit rejected")
		}
		if size > 1<<20 && (err == nil || pool != nil) {
			t.Fatal("oversized valid CA accepted")
		}
	}
}
