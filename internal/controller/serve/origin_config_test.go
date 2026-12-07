package serve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
)

type originValidationRepository struct {
	store.Repository
	epochRequested bool
}

func (r *originValidationRepository) NextHistoryEpoch(context.Context) (uint64, error) {
	r.epochRequested = true
	return 0, store.ErrStorage
}

// AB-10: ADR-084/121 apply before durable startup even without origin mTLS.
func TestAB10_RunRejectsInconsistentDirectOriginBeforeHistory(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*Config)
	}{
		{"header attribution", func(c *Config) { c.SourceAttribution = transport.SourceAttributionCloudflareMTLS }},
		{"unknown attribution", func(c *Config) { c.SourceAttribution = transport.SourceAttributionMode(255) }},
		{"mandatory tunnel", func(c *Config) { c.MandatoryTunnelPath = true }},
		{"header overwrite", func(c *Config) { c.CloudflareOverwritesIP = true }},
		{"client CA", func(c *Config) { c.OriginClientCAs = x509.NewCertPool() }},
		{"tunnel CIDRs", func(c *Config) { c.AllowedTunnelCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := &originValidationRepository{}
			cfg := Config{
				ControllerID: "controller.test", Repo: repo,
				Pepper:       pepper.FromBytes([pepper.Size]byte{1}),
				Certificates: []tls.Certificate{{}},
			}
			tt.edit(&cfg)
			if err := Run(t.Context(), cfg); !errors.Is(err, store.ErrInvalidInput) {
				t.Errorf("inconsistent origin error = %v, want invalid input", err)
			}
			if repo.epochRequested {
				t.Error("inconsistent origin reached history reservation")
			}
		})
	}
}

// AB-10: ADR-049 origin restrictions must hold when Run is called without the CLI.
func TestAB10_RunRejectsUnsafeOriginConfiguration(t *testing.T) {
	cert := testServeCertificate(t)
	for _, tt := range []struct {
		name string
		edit func(*Config)
	}{
		{"missing client CA", func(c *Config) { c.OriginClientCAs = nil }},
		{"missing source restriction", func(c *Config) { c.AllowedTunnelCIDRs = nil }},
		{"invalid source restriction", func(c *Config) { c.AllowedTunnelCIDRs = []netip.Prefix{{}} }},
		{"unrestricted source", func(c *Config) { c.AllowedTunnelCIDRs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }},
		{"unrestricted IPv6 source", func(c *Config) { c.AllowedTunnelCIDRs = []netip.Prefix{netip.MustParsePrefix("::/0")} }},
		{"wildcard listener", func(c *Config) { c.ListenAddr = "0.0.0.0:0" }},
		{"public listener", func(c *Config) { c.ListenAddr = "203.0.113.1:0" }},
		{"IPv6 wildcard listener", func(c *Config) { c.ListenAddr = "[::]:0" }},
		{"optional tunnel", func(c *Config) { c.MandatoryTunnelPath = false }},
		{"direct source attribution", func(c *Config) { c.SourceAttribution = transport.SourceAttributionDirectTCP }},
		{"unverified header attribution", func(c *Config) { c.CloudflareOverwritesIP = true }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo, err := sqlite.Open(t.Context(), sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = repo.Close() }()
			cfg := Config{
				ControllerID: "controller.test", Repo: repo,
				Pepper: pepper.FromBytes([pepper.Size]byte{1}), Certificates: []tls.Certificate{cert},
				ListenAddr: "127.0.0.1:0", OriginMTLS: true, OriginClientCAs: x509.NewCertPool(),
				AllowedTunnelCIDRs:  []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				MandatoryTunnelPath: true,
			}
			tt.edit(&cfg)
			ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
			defer cancel()
			if err := Run(ctx, cfg); !errors.Is(err, store.ErrInvalidInput) {
				t.Errorf("unsafe origin configuration accepted: %v", err)
			}
			if epoch, err := repo.NextHistoryEpoch(t.Context()); err != nil || epoch != 1 {
				t.Errorf("invalid configuration consumed history epoch: epoch=%d err=%v", epoch, err)
			}
		})
	}
}
