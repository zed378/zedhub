//go:build windows

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func testCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4102444800, 0),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestAB10_AB20_WindowsLoad(t *testing.T) {
	const users = "*S-1-5-32-545"
	grant := func(t *testing.T, path, rights string) {
		t.Helper()
		// #nosec G204 -- fixed tool and test paths.
		if out, err := exec.Command("icacls", path, "/grant", users+":"+rights).CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v: %s", err, out)
		}
	}
	type files struct{ config, ca, relay, proxy, creds, state string }
	for name, tc := range map[string]struct {
		change func(*testing.T, files, map[string]any)
		after  func(*testing.T, files)
		want   error
	}{
		"valid":                  {},
		"CA readable by users":   {after: func(t *testing.T, f files) { grant(t, f.ca, "(R)") }},
		"proxy readable":         {after: func(t *testing.T, f files) { grant(t, f.proxy, "(R)") }},
		"config readable":        {after: func(t *testing.T, f files) { grant(t, f.config, "(R)") }, want: ErrInvalidConfig},
		"CA writable by users":   {after: func(t *testing.T, f files) { grant(t, f.ca, "(W)") }, want: ErrInvalidConfig},
		"proxy writable":         {after: func(t *testing.T, f files) { grant(t, f.proxy, "(W)") }, want: ErrInvalidConfig},
		"state readable":         {after: func(t *testing.T, f files) { grant(t, f.state, "(R)") }, want: ErrInvalidConfig},
		"state missing":          {change: func(_ *testing.T, f files, c map[string]any) { c["stateDir"] = f.state + "2" }, want: ErrInvalidConfig},
		"path without a drive":   {change: func(_ *testing.T, _ files, c map[string]any) { c["caFile"] = "/ca.pem" }, want: ErrInvalidConfig},
		"network path":           {change: func(_ *testing.T, _ files, c map[string]any) { c["caFile"] = `\\server\share\ca.pem` }, want: ErrInvalidConfig},
		"relay CA missing":       {change: func(_ *testing.T, f files, c map[string]any) { c["relayCAFile"] = f.relay + "2" }, want: ErrInvalidConfig},
		"offered route":          {change: func(_ *testing.T, _ files, c map[string]any) { c["advertiseRoutes"] = []string{"192.0.2.0/24"} }, want: ErrUnsupportedSetting},
		"offered exit":           {change: func(_ *testing.T, _ files, c map[string]any) { c["advertiseExit"] = []string{"ipv4"} }, want: ErrUnsupportedSetting},
		"DNS of systemd":         {change: func(_ *testing.T, _ files, c map[string]any) { c["dnsMode"] = DNSModeResolved }, want: ErrUnsupportedSetting},
		"DNS without host rules": {change: func(_ *testing.T, _ files, c map[string]any) { c["dnsMode"] = DNSModeNone }},
	} {
		t.Run(name, func(t *testing.T) {
			state := winfile.UseForTest(t)
			d, err := winfile.OpenProtected(state, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Dir(state)
			f := files{filepath.Join(dir, "agent.json"), filepath.Join(dir, "ca.pem"), filepath.Join(dir, "relay.pem"),
				filepath.Join(dir, "proxy.json"), filepath.Join(dir, "proxy.cred"), state}
			settings := map[string]any{"controllerID": "controller.example", "caFile": f.ca, "relayCAFile": f.relay, "proxyFile": f.proxy, "stateDir": state}
			if tc.change != nil {
				tc.change(t, f, settings)
			}
			proxy := map[string]string{"url": "http://proxy.example:8080", "credentialsFile": f.creds}
			ca := testCA(t)
			for path, value := range map[string]any{f.config: settings, f.proxy: proxy, f.ca: ca, f.relay: ca, f.creds: []byte("agent:synthetic\n")} {
				data, ok := value.([]byte)
				if !ok {
					if data, err = json.Marshal(value); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.after != nil {
				tc.after(t, f)
			}
			cfg, err := Load(f.config)
			if !errors.Is(err, tc.want) || (cfg == nil) != (tc.want != nil) {
				t.Fatalf("got %v, %v", cfg, err)
			}
			if cfg == nil {
				return
			}
			if err := errors.Join(second(cfg.RootCAs()), second(cfg.RelayRootCAs())); err != nil {
				t.Fatal(err)
			}
			if p, err := cfg.LoadProxy(); err != nil || p == nil || p.Credentials == nil {
				t.Fatalf("proxy: %v", err)
			}
			grant(t, f.creds, "(R)")
			if _, err := cfg.LoadProxy(); err == nil {
				t.Fatal("loaded credentials that every user can read")
			}
		})
	}
}

func second[T any](_ T, err error) error { return err }

func TestWindowsDefaultPaths(t *testing.T) {
	for _, path := range []string{DefaultPath, DefaultStateDir} {
		if !filepath.IsAbs(path) || filepath.Base(filepath.Dir(path)) != "Zedhub" {
			t.Errorf("path %q", path)
		}
	}
}
