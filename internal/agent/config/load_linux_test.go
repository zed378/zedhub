//go:build linux

package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func configCA(t *testing.T, serial int64, isCA bool) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "synthetic-config-ca"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4102444800, 0),
		BasicConstraintsValid: true, IsCA: isCA, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert
}

func configFile(t *testing.T, ca []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, ca, 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(Config{ControllerURL: "https://controller.example", ControllerID: "controller.example", CAFile: caPath, StateDir: dir, ListenPort: 51820})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, caPath
}

func TestAB10_AB21_LoadRequiresCompleteCABundle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for configuration ownership")
	}
	ca, _ := configCA(t, 1, true)
	leaf, _ := configCA(t, 2, false)
	for name, data := range map[string][]byte{
		"malformed":        []byte("SYNTHETIC_SECRET_CA"),
		"empty":            nil,
		"non-ca":           leaf,
		"trailing-content": append(bytes.Clone(ca), []byte("SYNTHETIC_SECRET_CA")...),
		"oversized":        append(bytes.Clone(ca), bytes.Repeat([]byte(" "), (64<<10)+1-len(ca))...),
	} {
		t.Run(name, func(t *testing.T) {
			path, _ := configFile(t, data)
			cfg, err := Load(path)
			if cfg != nil || err != ErrInvalidConfig {
				t.Fatal("invalid CA bundle accepted or unsafe error returned")
			}
		})
	}
	for _, mode := range []os.FileMode{0o664, 0o646} {
		path, caPath := configFile(t, ca)
		if err := os.Chmod(caPath, mode); err != nil {
			t.Fatal(err)
		}
		if cfg, err := Load(path); cfg != nil || err != ErrInvalidConfig {
			t.Fatal("writable CA file accepted")
		}
	}
}

func TestAB10_LoadRetainsIndependentExplicitTrust(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for configuration ownership")
	}
	ca, _ := configCA(t, 1, true)
	rotated, extra := configCA(t, 2, true)
	path, caPath := configFile(t, append(bytes.Clone(ca), rotated...))
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	trusted, ok := any(cfg).(trustConfig)
	if !ok {
		t.Fatal("configuration has no validated trust accessor")
	}
	pool, err := trusted.RootCAs()
	if err != nil || pool == nil {
		t.Fatal("loaded configuration lost explicit trust")
	}
	want := x509.NewCertPool()
	if !want.AppendCertsFromPEM(append(bytes.Clone(ca), rotated...)) || !pool.Equal(want) {
		t.Fatal("loaded trust differs from explicit rotation bundle")
	}
	// ADR-102: later path replacement must not change the pool already loaded.
	if err := os.WriteFile(caPath, []byte("SYNTHETIC_SECRET_CA"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.CAFile = "/missing"
	_, another := configCA(t, 3, true)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			copyPool, err := trusted.RootCAs()
			if err != nil || copyPool == nil || !copyPool.Equal(want) {
				t.Error("retained CA pool changed")
				return
			}
			copyPool.AddCert(another)
			copyPool.AddCert(extra)
		})
	}
	workers.Wait()
	final, err := trusted.RootCAs()
	if err != nil || final == nil || !final.Equal(want) {
		t.Fatal("caller mutation changed configuration trust")
	}
}

func TestAB10_LoadRelayCAFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for configuration ownership")
	}
	ca, _ := configCA(t, 1, true)
	relayCA, _ := configCA(t, 2, true)
	path, caPath := configFile(t, ca)
	relayPath := filepath.Join(filepath.Dir(caPath), "relay-ca.pem")
	data, err := json.Marshal(Config{ControllerURL: "https://controller.example", ControllerID: "controller.example", CAFile: caPath, RelayCAFile: relayPath, StateDir: filepath.Dir(caPath), ListenPort: 51820})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// ADR-177: a configured but missing or invalid bundle fails closed.
	if cfg, err := Load(path); cfg != nil || err != ErrInvalidConfig {
		t.Fatal("missing relay CA bundle accepted")
	}
	if err := os.WriteFile(relayPath, []byte("SYNTHETIC_SECRET_CA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(path); cfg != nil || err != ErrInvalidConfig {
		t.Fatal("malformed relay CA bundle accepted")
	}
	if err := os.WriteFile(relayPath, relayCA, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := cfg.RelayRootCAs()
	want := x509.NewCertPool()
	if err != nil || !want.AppendCertsFromPEM(relayCA) || !pool.Equal(want) {
		t.Fatal("relay trust differs from the configured bundle")
	}
}
