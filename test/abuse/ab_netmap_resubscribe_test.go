package abuse

import (
	"context"
	"errors"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestAB10_AB12_Netmap_ResubscribeDoesNotReuseEnvelopeIdentity(t *testing.T) {
	for _, mode := range []string{"lease-only", "missed-delta", "installed-delta"} {
		t.Run(mode, func(t *testing.T) {
			repo, networkID, h := openNetmapTestStore(t)
			a := enrollNetmapTestNode(t, repo, h, networkID, "resubscribe-a", 2)
			b := enrollNetmapTestNode(t, repo, h, networkID, "resubscribe-b", 3)
			_ = enrollNetmapTestNode(t, repo, h, networkID, "resubscribe-hidden", 4)
			hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{Repo: repo, HistoryEpoch: 301, Now: h.clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			client, _ := newNetmapIntegrationServer(t, h, hub)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			firstCtx, cancelFirst := context.WithCancel(ctx)
			defer cancelFirst()
			stream := startNetmapStream(t, client, networkID, a, firstCtx)
			msg, err := stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			initial := msg.GetNetmap()
			installer := &restartFakeInstaller{}
			receiver := newRestartReceiver(t, h.clock, installer, initial, 0)
			if err := receiver.HandleNetmap(ctx, initial); err != nil {
				t.Fatal(err)
			}
			if mode != "lease-only" {
				createNetmapTestGrant(t, repo, networkID, a, b, h.clock.Now().Unix()+1)
				if err := hub.PollOnce(ctx); err != nil {
					t.Fatal(err)
				}
				msg, err = stream.Recv()
				if err != nil || msg.GetNetmap().GetDelta() == nil {
					t.Fatalf("receive delta: %v", err)
				}
				if mode == "installed-delta" {
					if err := receiver.HandleNetmap(ctx, msg.GetNetmap()); err != nil {
						t.Fatal(err)
					}
				}
			}
			cancelFirst()
			if !receiver.CheckLease(ctx) || !installer.gateOpen {
				t.Fatal("disconnect closed an unexpired installed view")
			}
			// ADR-030/067: fresh proof and snapshot, with diagnostic counters
			// unable to authorize replay or change duplicate integrity rules.
			h.clock.Advance(time.Second)
			stream = startNetmapStream(t, client, networkID, a, ctx)
			msg, err = stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			fresh := msg.GetNetmap()
			if fresh.GetSnapshot() == nil {
				t.Fatal("resubscribe did not send a full snapshot")
			}
			if err := receiver.HandleNetmap(ctx, fresh); err != nil {
				t.Fatalf("install resubscribe snapshot (epoch=%d seq=%d after epoch=%d seq=%d): %v", fresh.GetHistoryEpoch(), fresh.GetSeq(), receiver.Status().HistoryEpoch, receiver.Status().Seq, err)
			}
			wantPeers := 0
			if mode != "lease-only" {
				wantPeers = 1
			}
			peers := receiver.AuthorizedPeers()
			if len(peers) != wantPeers || (wantPeers == 1 && peers[0].NodeID != b.String()) || !installer.gateOpen {
				t.Fatal("resubscribe did not preserve the minimal authorized view and gate")
			}
			applied := len(installer.views)
			if err := receiver.HandleNetmap(ctx, proto.Clone(fresh).(*controlv1.NetmapEnvelope)); err != nil || len(installer.views) != applied {
				t.Fatalf("exact duplicate was not a no-op: %v", err)
			}
			conflict := proto.Clone(fresh).(*controlv1.NetmapEnvelope)
			conflict.GeneratedUnixNs++
			if err := receiver.HandleNetmap(ctx, conflict); !errors.Is(err, agentnetmap.ErrConflictingDuplicate) || installer.gateOpen || len(installer.views) != applied {
				t.Fatalf("conflicting duplicate did not fail closed: %v", err)
			}
		})
	}
}
