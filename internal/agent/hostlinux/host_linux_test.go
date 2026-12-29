//go:build linux

package hostlinux

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/filter"
)

func TestAB10_ConstructorsDeferHostIO(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cfg := config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820}
	dp, err := NewDataplane(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := dp.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := NewFilter(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.EnsureClosedTable(context.Background(), false); !errors.Is(err, filter.ErrNFTVersionProbeFailed) {
		t.Fatalf("missing nft = %v", err)
	}
}

func TestAB10_AB12_RefusedVersionPreservesCloseOnlySeam(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	t.Setenv("U158_NFT_LOG", logPath)
	// ADR-106: emulate only the process boundary; no real nft or host object.
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$U158_NFT_LOG\"\nif [ \"$1\" = '--version' ]; then\n  printf 'nftables v1.0.0\\n'\n  exit 0\nfi\nwhile IFS= read -r line; do printf '%s\\n' \"$line\" >> \"$U158_NFT_LOG\"; done\n"
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	f, err := NewFilter(config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.EnsureClosedTable(context.Background(), true); !errors.Is(err, filter.ErrUnsupportedNFTVersion) {
		t.Fatalf("version refusal = %v", err)
	}
	closer, ok := f.(interface{ CloseGateOnVersionRefusal(context.Context) error })
	if !ok {
		t.Fatal("ADR-106 close-only seam erased")
	}
	for range 2 {
		if err := closer.CloseGateOnVersionRefusal(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.OpenGate(context.Background(), filter.DefaultTransactionTimeout); err == nil {
		t.Fatal("refused filter opened")
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "--version\n-f -\nflush set inet zedhub_filter gate_open" {
		t.Fatalf("unexpected nft operations: %q", data)
	}
}
