//go:build linux

package filter

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// TestLinuxNFTNamespaceSmoke never runs nft in the root namespace (ADR-055).
// Re-execution enters an exclusively created zhlab- namespace first.
func TestLinuxNFTNamespaceSmoke(t *testing.T) {
	if os.Getenv("ZEDHUB_TEST_NFT_NETNS") != "1" {
		t.Skip("set ZEDHUB_TEST_NFT_NETNS=1 for root-only namespace smoke test")
	}
	namespace := os.Getenv("ZEDHUB_NFT_TEST_CHILD")
	if namespace != "" {
		if !strings.HasPrefix(namespace, "zhlab-") {
			t.Fatal("refusing namespace without zhlab- prefix")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "ip", "netns", "identify").Output()
		if err != nil || string(out) != namespace+"\n" {
			t.Fatal("refusing nft outside owned namespace")
		}
		m, err := NewManager(Config{TableName: "zhlab-smoke", InterfaceName: "zhlab-wg"})
		if err != nil {
			t.Fatal(err)
		}
		if err = m.EnsureClosedTable(ctx, false); err != nil {
			t.Fatal(err)
		}
		if _, err = m.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); err != nil {
			t.Fatal(err)
		}
		policy := fixturePolicy()
		if err = m.ReplaceSets(ctx, policy); err != nil {
			t.Fatal(err)
		}
		if _, err = m.VerifyStaticSets(ctx, policy, ""); err != nil {
			t.Fatal(err)
		}
		if err = m.OpenGate(ctx, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if _, err = m.VerifyStaticSets(ctx, policy, "zhlab-wg"); err != nil {
			t.Fatal(err)
		}
		if err = m.CloseGate(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err = m.VerifyStaticSets(ctx, policy, ""); err != nil {
			t.Fatal(err)
		}
		if err = m.DeleteTable(ctx); err != nil {
			t.Fatal(err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit privileged test requires root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	namespace = fmt.Sprintf("zhlab-nft-%d", os.Getpid())
	if out, err := exec.CommandContext(ctx, "ip", "netns", "add", namespace).CombinedOutput(); err != nil {
		t.Fatalf("create namespace: %v: %s", err, out)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		if out, err := exec.CommandContext(cleanupCtx, "ip", "netns", "del", namespace).CombinedOutput(); err != nil {
			t.Errorf("cleanup: %v: %s", err, out)
		}
	})
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", namespace, executable, "-test.run=^TestLinuxNFTNamespaceSmoke$", "-test.v")
	cmd.Env = append(os.Environ(), "ZEDHUB_NFT_TEST_CHILD="+namespace)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("namespace smoke: %v: %s", err, out)
	}
}
