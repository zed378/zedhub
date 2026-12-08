package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// AB-04, P1-13: exercise the same bounded PEM reader used for CA files.
func FuzzLabTLSLoadPool(f *testing.F) {
	dir := f.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := writeTLS(path, filepath.Join(dir, "key.pem"), "127.0.0.1", "controller.zhlab.test"); err != nil {
		f.Fatal(err)
	}
	cert, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(cert)
	f.Add([]byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----"))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{'\n'}, maxCAPEMBytes+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxCAPEMBytes+1 {
			return
		}
		r := bytes.NewReader(data)
		pool, err := loadPoolReader(r)
		if len(data)-r.Len() > maxCAPEMBytes+1 {
			t.Fatal("CA read budget exceeded")
		}
		if len(data) > maxCAPEMBytes && (err == nil || pool != nil) {
			t.Fatal("oversized PEM accepted")
		}
		if (err == nil) != (pool != nil) {
			t.Fatal("pool and error disagree")
		}
	})
}
