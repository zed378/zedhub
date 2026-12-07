//go:build linux

package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

type projectionBarrier struct{ applied, closed int }

func (b *projectionBarrier) Apply(context.Context, admission.View, [32]byte) error {
	b.applied++
	return nil
}
func (b *projectionBarrier) CloseGateOnExpiry(context.Context) error { b.closed++; return nil }
func (b *projectionBarrier) Status() install.Status                  { return install.Status{} }

func publishedViews(t *testing.T) (*adapters.Views, context.Context) {
	t.Helper()
	v, err := adapters.NewViews(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Detach)
	deadline := time.Now().Add(time.Minute)
	err = v.Publish(adapters.InstalledView{Deadline: deadline,
		Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 1, ActivePolicyRevision: 1, LeaseExpiresUnixS: deadline.Unix()},
		Netmap:       agentnetmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseExpiresUnixS: deadline.Unix()},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, lifetime := v.Installed()
	if lifetime == nil {
		t.Fatal("fixture was not published")
	}
	return v, lifetime
}

func TestAB12_BootstrapInvalidCandidateCancelsVisibleGeneration(t *testing.T) {
	views, lifetime := publishedViews(t)
	barrier := &projectionBarrier{}
	a := installedApplier{installer: barrier, views: views}
	if a.ApplyView(context.Background(), agentnetmap.CandidateView{}) == nil {
		t.Fatal("nil effective view accepted")
	}
	if lifetime.Err() == nil || barrier.applied != 0 {
		t.Fatal("old authorization retained or invalid candidate applied")
	}
}

func TestAB10_BootstrapIntegrityFailureInvalidatesBeforeGateClose(t *testing.T) {
	views, lifetime := publishedViews(t)
	barrier := &projectionBarrier{}
	a := installedApplier{installer: barrier, views: views}
	a.OnIntegrityError(context.Background(), errors.New("SYNTHETIC_SECRET_INTEGRITY"))
	if lifetime.Err() == nil || barrier.closed != 1 {
		t.Fatal("integrity failure did not cancel authority and close gate")
	}
}

func TestAB13_BootstrapProjectionKeepsEarlierKeyCutoff(t *testing.T) {
	const network = "11111111-1111-4111-8111-111111111111"
	const node = "22222222-2222-4222-8222-222222222222"
	const peer = "33333333-3333-4333-8333-333333333333"
	now := time.Now()
	key, peerKey := make([]byte, 32), make([]byte, 32)
	key[0], peerKey[0] = 1, 2
	c := agentnetmap.CandidateView{HistoryEpoch: 1, Seq: 2, PolicyRevision: 3, LeaseIssuedUnixS: now.Unix(), LeaseExpiresUnixS: now.Add(time.Hour).Unix(), MonotonicDeadline: now.Add(5 * time.Minute), EffectiveView: &controlv1.NetmapSnapshot{
		Self:  &controlv1.SelfNode{NodeId: node, NetworkId: network, NodePublicKey: key, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, Addresses: []string{"100.64.0.1/32", "fd00::1/128"}, NodeKeyExpiresUnixS: now.Add(30 * time.Minute).Unix()},
		Peers: []*controlv1.PeerView{{NodeId: peer, NodePublicKey: peerKey, AllowedIps: []string{"100.64.0.2/32", "fd00::2/128"}, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, NodeKeyExpiresUnixS: now.Add(10 * time.Minute).Unix()}},
	}}
	v, peers, deadline, err := materialize(c, admission.LocalIdentity{NetworkID: network, NodeID: node, NodePublicKey: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admission.ValidateView(v, admission.LocalIdentity{NetworkID: network, NodeID: node, NodePublicKey: [32]byte{1}}); err != nil {
		t.Fatalf("admit materialized delta: %v", err)
	}
	if peers[0].LeaseExpiresUnixS != c.LeaseExpiresUnixS {
		t.Fatal("delta projection lost the installed snapshot lease")
	}
	if v.BaseSeq != 1 || len(peers) != 1 || peers[0].MayInitiateEcho || peers[0].Addresses[0].String() != "100.64.0.2" {
		t.Fatal("projection widened or altered the installed peer")
	}
	if !deadline.Equal(c.MonotonicDeadline) || !v.MonotonicDeadline.Equal(deadline) {
		t.Fatal("projection and admission did not preserve the receipt cutoff")
	}
}

func FuzzBootstrapViewMaterialization(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		// ADR-046: preserve the wire size bound before protobuf allocation.
		if len(data) > 1<<20 {
			return
		}
		var snapshot controlv1.NetmapSnapshot
		if proto.Unmarshal(data, &snapshot) != nil {
			return
		}
		_, _, _, _ = materialize(agentnetmap.CandidateView{EffectiveView: &snapshot}, admission.LocalIdentity{})
	})
}
