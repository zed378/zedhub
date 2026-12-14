package abuse

import (
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB03_TombstonePruneReleasesMachineAndNameButReservesBothAddresses(t *testing.T) {
	h, identity, oldID := setupEnrolledNodeHarness(t)
	ctx := t.Context()
	network := h.netA.NetworkID
	old, err := h.repo.GetNode(ctx, network, oldID)
	if err != nil {
		t.Fatal(err)
	}
	now := h.clock.Now().Unix()
	if _, err := h.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: network, NodeID: oldID, ToState: store.NodeStateRemoved,
		NowUnix: now, Audit: auditFor("node.remove", "node", &oldID, now),
	}); err != nil {
		t.Fatal(err)
	}

	h.clock.Advance(90 * 24 * time.Hour)
	if n, err := h.repo.PruneRemovedNodes(ctx, h.clock.Now().Unix(), 1000); err != nil || n != 0 {
		t.Fatalf("prune at retention cutoff = %d, %v", n, err)
	}
	_, key := h.issueKey(t, network, false, time.Hour)
	op := []byte("replacement-node")
	if _, err := runOneEnrollRPC(t, h, identity, network, key, op); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("enrollment at cutoff = %v, want AlreadyExists", err)
	}

	h.clock.Advance(time.Second)
	if n, err := h.repo.PruneRemovedNodes(ctx, h.clock.Now().Unix(), 1000); err != nil || n == 0 {
		t.Fatalf("prune after retention cutoff = %d, %v", n, err)
	}
	self, err := runOneEnrollRPC(t, h, identity, network, key, op)
	if err != nil {
		t.Fatalf("enrollment after prune with same one-shot key: %v", err)
	}
	newID, err := store.ParseID(self.GetNodeId())
	if err != nil || newID == oldID {
		t.Fatalf("expected a fresh node ID after prune, parse error = %v", err)
	}
	replacement, err := h.repo.GetNode(ctx, network, newID)
	if err != nil {
		t.Fatal(err)
	}
	if replacement.Node.Name != old.Node.Name || replacement.Node.State != store.NodeStateActive {
		t.Fatal("replacement did not receive the released name and active membership")
	}
	if replacement.Allocation.IPv4 == old.Allocation.IPv4 || replacement.Allocation.IPv6 == old.Allocation.IPv6 {
		t.Fatal("replacement reused a reserved address")
	}
	want := []string{"10.120.0.2/32", "fd11:2233:4455::1:1/128"}
	if !slices.Equal(self.GetAddresses(), want) {
		t.Fatalf("agent received %v, want next free addresses %v", self.GetAddresses(), want)
	}
}
