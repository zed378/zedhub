package admin_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
)

func TestAB10_AB21_ServeRejectsOriginConfigurationBeforeDBPreparation(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedPair(t, dir)
	for _, tc := range []struct {
		name  string
		flags []string
	}{
		{"mandatory without mtls", []string{"--mandatory-tunnel"}},
		{"overwrite without mtls", []string{"--cloudflare-overwrites-ip"}},
		{"ca without mtls", []string{"--origin-client-ca=" + certPath}},
		{"cidr without mtls", []string{"--allowed-tunnel-cidr=127.0.0.1/32"}},
		{"mtls without mandatory tunnel", []string{"--origin-mtls", "--origin-client-ca=" + certPath, "--allowed-tunnel-cidr=127.0.0.1/32"}},
		{"mtls without cidr", []string{"--origin-mtls", "--origin-client-ca=" + certPath, "--mandatory-tunnel"}},
		{"mtls with wildcard cidr", []string{"--origin-mtls", "--origin-client-ca=" + certPath, "--mandatory-tunnel", "--allowed-tunnel-cidr=0.0.0.0/0"}},
		{"mtls with direct attribution", []string{"--origin-mtls", "--origin-client-ca=" + certPath, "--mandatory-tunnel", "--allowed-tunnel-cidr=127.0.0.1/32", "--source-attribution=direct-tcp"}},
		{"mtls with unverified headers", []string{"--origin-mtls", "--origin-client-ca=" + certPath, "--mandatory-tunnel", "--allowed-tunnel-cidr=127.0.0.1/32", "--cloudflare-overwrites-ip"}},
		{"mtls with public listener", []string{"--origin-mtls", "--origin-client-ca=" + certPath, "--mandatory-tunnel", "--allowed-tunnel-cidr=127.0.0.1/32", "--listen=203.0.113.1:8443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbDir := filepath.Join(t.TempDir(), "state")
			args := []string{
				"serve", "--controller-id=controller.test", "--db=" + filepath.Join(dbDir, "controller.db"),
				"--pepper-file=" + filepath.Join(dir, "absent-pepper"), "--tls-cert=" + certPath, "--tls-key=" + keyPath,
			}
			var out, diagnostic bytes.Buffer
			code := admin.RunWithOptions(context.Background(), append(args, tc.flags...), &out, &diagnostic, "dev", testOpts(0))
			// ADR-049/084: invalid origin posture must fail before database or
			// sidecar creation, even when callers bypass the command wrapper.
			if _, err := os.Stat(dbDir); !os.IsNotExist(err) {
				t.Errorf("invalid configuration prepared database storage: %v", err)
			}
			if code != admin.ExitUsage || !strings.Contains(diagnostic.String(), "error: invalid input") {
				t.Errorf("exit=%d diagnostic=%q", code, diagnostic.String())
			}
			if out.Len() != 0 || strings.Contains(diagnostic.String(), dir) {
				t.Error("invalid configuration reached serving or exposed paths")
			}
		})
	}
}
