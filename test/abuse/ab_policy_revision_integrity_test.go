package abuse

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/keys"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// AB-10/12, ADR-030/051: S4(e3)'s validly sequenced peer-removal delta
// must close the real installer's gate without applying the altered policy.
// Compose also exercises the production integrity callback (P1-10).
func TestAB10_AB12_PolicyRevisionIntegrity(t *testing.T) {
	for _, mutation := range []string{"remove_peer", "change_permission", "endpoint_only"} {
		t.Run(mutation, func(t *testing.T) {
			identity, err := keys.Generate()
			if err != nil {
				t.Fatal("generate synthetic identity")
			}
			pub := identity.PublicKeys()
			f := &abRuntimeFilter{}
			d := &policyIntegrityDevice{}
			s := &abRuntimeStore{rec: &state.Record{
				NetworkID: abRuntimeNetUUID, RecipientNodeID: abRuntimeNodeUUID,
				MachinePublicKey: pub.Machine, NodePublicKey: pub.Node,
				ControllerOrigin: "https://controller.test",
			}}
			w, err := daemon.Compose(daemon.Inputs{
				Identity: identity, ControllerID: "controller.test",
				Installation: install.Config{
					Local:            admission.LocalIdentity{NetworkID: abRuntimeNetUUID, NodeID: abRuntimeNodeUUID, NodePublicKey: pub.Node},
					ControllerOrigin: "https://controller.test", Enrolled: true, ListenPort: 51820,
					Filter: f, Dataplane: d, StateStore: s,
				},
				Transport: agentctl.ClientConfig{ControllerURL: "https://controller.test", RootCAs: x509.NewCertPool()},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // ADR-098 initial budget.
			defer cancel()
			if err := w.Installer.Start(ctx, pub.Machine); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
				defer stop()
				if err := w.Installer.Down(cleanup); err != nil {
					t.Error(err)
				}
			})
			now := time.Now().UTC().Unix()
			snapshot := abRuntimeSnapshot(1, 1, 7, now, now+3300, now+3600)
			snapshot.GetSnapshot().Self.NodePublicKey = append([]byte(nil), pub.Node[:]...)
			if err := w.Receiver.HandleNetmap(ctx, snapshot); err != nil {
				t.Fatal(err)
			}
			if !w.Installer.Status().GateOpen || !f.isOpen() || len(w.Receiver.AuthorizedPeers()) != 1 || d.applyCount() != 1 {
				t.Fatal("initial authorized view was not installed with an open gate")
			}
			before := w.Receiver.Status()
			peer := proto.Clone(snapshot.GetSnapshot().GetPeers()[0]).(*controlv1.PeerView)
			delta := &controlv1.NetmapDelta{}
			switch mutation {
			case "remove_peer":
				delta.RemovePeerIds = []string{peer.GetNodeId()}
			case "change_permission":
				peer.MayInitiateEcho = false
				delta.UpsertPeers = []*controlv1.PeerView{peer}
			case "endpoint_only":
				peer.Endpoints = []string{"198.51.100.3:51820"}
				delta.UpsertPeers = []*controlv1.PeerView{peer}
			}
			env := &controlv1.NetmapEnvelope{
				ProtocolMajor: 1, NetworkId: abRuntimeNetUUID, RecipientNodeId: abRuntimeNodeUUID,
				HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 7,
				Payload: &controlv1.NetmapEnvelope_Delta{Delta: delta},
			}
			if err := controlproto.ValidateStrictP1NetmapEnvelope(env); err != nil {
				t.Fatalf("fixture must pass wire validation: %v", err)
			}
			err = w.Receiver.HandleNetmap(ctx, env)
			if mutation == "endpoint_only" {
				// ADR-088 excludes endpoint changes from effective authorization.
				if err != nil || !w.Installer.Status().GateOpen || !f.isOpen() || d.applyCount() != 2 || w.Receiver.Status().Seq != 2 {
					t.Fatalf("endpoint-only positive control failed: %v", err)
				}
				return
			}
			if !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) || ctx.Err() != nil {
				t.Fatalf("expected integrity classification with live caller context: %v", err)
			}
			if w.Installer.Status().GateOpen || f.isOpen() {
				t.Fatal("integrity rejection left gate open")
			}
			if d.applyCount() != 1 || w.Receiver.Status() != before {
				t.Fatal("rejected delta changed installed peers, sequencing, revision or lease")
			}
			if len(w.Receiver.AuthorizedPeers()) != 0 {
				t.Fatal("integrity rejection retained local peer authority")
			}
			// ADR-030/051: another delta cannot recover invalidated authority;
			// reconnect must request a fresh snapshot, preserving diagnostic seq.
			env.PolicyRevision = 8
			if err := w.Receiver.HandleNetmap(ctx, env); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
				t.Fatalf("delta recovered authority without a snapshot: %v", err)
			}
			sub, err := w.Receiver.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1})
			if err != nil || sub.GetLastSeq() != 1 || sub.GetLastHistoryEpoch() != 1 {
				t.Fatalf("resubscribe lost installed cursor: %v", err)
			}
			snapshot.HistoryEpoch, snapshot.PolicyRevision = 2, 8
			if err := w.Receiver.HandleNetmap(ctx, snapshot); err != nil {
				t.Fatalf("fresh higher-revision snapshot failed to recover: %v", err)
			}
			if !w.Installer.Status().GateOpen || !f.isOpen() || d.applyCount() != 2 || len(w.Receiver.AuthorizedPeers()) != 1 {
				t.Fatal("fresh snapshot failed to restore coherent authority")
			}
		})
	}
}

type policyIntegrityDevice struct {
	abRuntimeDataplane
	applyMu sync.Mutex
	applies int
}

func (d *policyIntegrityDevice) Apply(ctx context.Context, _ wg.DeviceSpec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.applyMu.Lock()
	d.applies++
	d.applyMu.Unlock()
	return nil
}

func (d *policyIntegrityDevice) applyCount() int {
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	return d.applies
}
