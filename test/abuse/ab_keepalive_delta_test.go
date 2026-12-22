package abuse

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type keepaliveDeltaReceiver struct {
	*agentnetmap.Receiver
	afterSnapshot, beforeDelta agentnetmap.StatusSnapshot
	stop                       context.CancelFunc
}

func (r *keepaliveDeltaReceiver) HandleNetmap(ctx context.Context, env *controlv1.NetmapEnvelope) error {
	// ADR-139: ordered dispatch puts this read after both keepalives, before
	// the delta can overwrite the sequence and revision under test.
	if env.GetDelta() != nil {
		r.beforeDelta = r.Status()
	}
	if err := r.Receiver.HandleNetmap(ctx, env); err != nil {
		return err
	}
	if env.GetSnapshot() != nil {
		r.afterSnapshot = r.Status()
	} else {
		r.stop()
	}
	return nil
}

func TestAB13_KeepalivesThenConsecutiveDelta(t *testing.T) {
	// Two real ADR-139 intervals take a minute; run beside the rest of the suite.
	t.Parallel()
	clock := newTestFakeClock()
	now := clock.Now().Unix()
	snapshot := abRuntimeSnapshot(1, 1, 1, now, now+3600, now+7200)
	delta := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: abRuntimeNetUUID, RecipientNodeId: abRuntimeNodeUUID,
		HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 2,
		Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{
			RemovePeerIds: []string{abRuntimePeerUUID},
		}},
	}
	pki := newSyntheticPKI(t, "controller.test")
	metrics := transport.NewAdmissionController(nil)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{pki.serverCert}, Admission: metrics,
		ChallengeHandler: newMockChallengeHandler(abRuntimeNodeUUID),
		NetmapStreamer: &mockNetmapStreamer{onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
			snapshot.ProtocolMinor = session.SelectedVersion.Minor
			delta.ProtocolMinor = session.SelectedVersion.Minor
			if err := sender.Send(snapshot); err != nil {
				return err
			}
			// ADR-139: only an opted-in stream produces successful idle writes.
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for metrics.Snapshot().KeepaliveSent < 2 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-tick.C:
				}
			}
			clock.Advance(2 * controlproto.KeepaliveInterval)
			if err := sender.Send(delta); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		}},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 4*controlproto.KeepaliveInterval+15*time.Second)
	defer cancel()
	installer := &restartFakeInstaller{}
	handler := &keepaliveDeltaReceiver{Receiver: newRestartReceiver(t, clock, installer, snapshot, 0), stop: cancel}
	client, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(), RootCAs: pki.caPool,
		Authenticator: newMockAgentAuth(t, abRuntimeNetUUID, abRuntimeNodeUUID), NetmapHandler: handler,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = client.DialAndRunOnce(ctx)
	if sent := metrics.Snapshot().KeepaliveSent; sent < 2 || len(installer.views) != 2 {
		t.Fatalf("got %d keepalives and %d installs, want at least two keepalives and two installs: %v", sent, len(installer.views), err)
	}
	first := handler.afterSnapshot
	if !first.HasInstalled || first.Seq != 1 || first.PolicyRevision != 1 || first.PeerCount != 1 || first.LeaseIssuedUnixS != now || first.LeaseExpiresUnixS != now+3600 {
		t.Fatalf("unexpected snapshot status: %+v", first)
	}
	if handler.beforeDelta != first {
		t.Fatalf("keepalives changed receiver status from %+v to %+v", first, handler.beforeDelta)
	}
	last := handler.Status()
	if !last.HasInstalled || last.Seq != 2 || last.PolicyRevision != 2 || last.PeerCount != 0 || installer.views[1].IsSnapshot {
		t.Fatalf("peer removal delta did not apply: %+v", last)
	}
	// ADR-045/AB-13: unchanged wall timestamps alone would miss a renewed monotonic lease.
	if last.LeaseIssuedUnixS != first.LeaseIssuedUnixS || last.LeaseExpiresUnixS != first.LeaseExpiresUnixS || last.LeaseExpired || !installer.views[1].MonotonicDeadline.Equal(installer.views[0].MonotonicDeadline) {
		t.Fatalf("delta changed the snapshot lease: %+v", last)
	}
}
