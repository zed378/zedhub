//go:build linux

package filter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// AB-10 (ADR-239): the real nft and kernel replace the table of a killed agent
// whose interface name changed, but not while that interface exists.
func TestAB10_NFTRenamedInterface(t *testing.T) {
	if os.Getenv("ZEDHUB_TEST_NFT_NETNS") != "1" {
		t.Skip("set ZEDHUB_TEST_NFT_NETNS=1 for root-only namespace smoke test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if namespace := os.Getenv("ZEDHUB_NFT_RENAMED_CHILD"); namespace != "" {
		out, err := exec.CommandContext(ctx, "ip", "netns", "identify").Output()
		if err != nil || !strings.HasPrefix(namespace, "zhlab-") || string(out) != namespace+"\n" {
			t.Fatal("refusing nft outside owned namespace")
		}
		old, err := NewManager(Config{TableName: "zhlab-smoke", InterfaceName: "zhlab-old"})
		if err != nil {
			t.Fatal(err)
		}
		if err := old.EnsureClosedTable(ctx, false); err != nil {
			t.Fatal(err)
		}
		if err := old.ReplaceSets(ctx, fixturePolicy()); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.CommandContext(ctx, "ip", "link", "add", "zhlab-old", "type", "dummy").CombinedOutput(); err != nil {
			t.Fatalf("dummy link: %v: %s", err, out)
		}
		if err := old.OpenGate(ctx, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		renamed, err := NewManager(Config{TableName: "zhlab-smoke", InterfaceName: "zhlab-new"})
		if err != nil {
			t.Fatal(err)
		}
		if err := renamed.EnsureClosedTable(ctx, true); !errors.Is(err, ErrOwnershipCollision) {
			t.Fatalf("table of an existing interface: %v", err)
		}
		if out, err := exec.CommandContext(ctx, "ip", "link", "del", "zhlab-old").CombinedOutput(); err != nil {
			t.Fatalf("remove link: %v: %s", err, out)
		}
		if err := renamed.EnsureClosedTable(ctx, true); err != nil {
			t.Fatal(err)
		}
		if err := renamed.DeleteTable(ctx); err != nil {
			t.Fatal(err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit privileged test requires root")
	}
	namespace := fmt.Sprintf("zhlab-ren-%d", os.Getpid())
	if out, err := exec.CommandContext(ctx, "ip", "netns", "add", namespace).CombinedOutput(); err != nil {
		t.Fatalf("create namespace: %v: %s", err, out)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if out, err := exec.CommandContext(cleanup, "ip", "netns", "del", namespace).CombinedOutput(); err != nil {
			t.Errorf("cleanup: %v: %s", err, out)
		}
	})
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", namespace, executable, "-test.run=^TestAB10_NFTRenamedInterface$", "-test.v")
	cmd.Env = append(os.Environ(), "ZEDHUB_NFT_RENAMED_CHILD="+namespace)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("renamed interface: %v: %s", err, out)
	}
}
