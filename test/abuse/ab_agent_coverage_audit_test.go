package abuse

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestAB01_AgentCoverage_PendingRetryRejectsAmbiguousBinding(t *testing.T) {
	// ADR-105: accepting an escaped duplicate could replace a retry binding.
	const valid = `{"version":1,"controller_id":"audit-controller","network_id":"11111111-1111-4111-8111-111111111111","client_op_id":"AQ=="}`
	pending, err := identity.ParsePending([]byte(valid))
	if err != nil || pending == nil || !bytes.Equal(pending.ClientOpID, []byte{1}) {
		t.Fatal("valid synthetic pending binding rejected")
	}
	for name, suffix := range map[string]string{
		"operation":  `,"client_\u006fp_id":"Ag=="}`,
		"network":    `,"network_\u0069d":"22222222-2222-4222-8222-222222222222"}`,
		"controller": `,"\u0063ontroller_id":"other-controller"}`,
		"credential": `,"preauth_key":"SYNTHETIC_SECRET_PENDING_AUDIT"}`,
		"node":       `,"node_id":"22222222-2222-4222-8222-222222222222"}`,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := identity.ParsePending([]byte(strings.TrimSuffix(valid, "}") + suffix))
			if got != nil || !errors.Is(err, identity.ErrInvalid) {
				t.Fatal("ambiguous or credential-bearing pending binding accepted")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_PENDING_AUDIT") {
				t.Fatal("pending binding diagnostic disclosed rejected credential")
			}
		})
	}
}

func TestAB10_AgentCoverage_RejectedIdentityRequiresFreshSnapshot(t *testing.T) {
	// ADR-030/051: a rejected update hides the directory, and an exact replay
	// must not restore it without a newly validated and installed snapshot.
	applier := &receiverRecordingApplier{}
	r := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
	good := netmapBoundFixture()
	if err := r.HandleNetmap(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	if len(r.AuthorizedPeers()) != 1 {
		t.Fatal("positive control did not install a peer")
	}
	bad := proto.Clone(good).(*controlv1.NetmapEnvelope)
	bad.Seq, bad.PolicyRevision = 2, 2
	bad.GetSnapshot().Self.NodePublicKey = bytes.Repeat([]byte{3}, 32)
	if err := r.HandleNetmap(t.Context(), bad); !errors.Is(err, agentnetmap.ErrIdentityMismatch) {
		t.Fatal("foreign self key was not rejected at the receiver boundary")
	}
	if len(applier.views) != 1 || len(r.AuthorizedPeers()) != 0 {
		t.Fatal("rejected identity installed or retained peer disclosure")
	}
	if err := r.HandleNetmap(t.Context(), good); err != nil {
		t.Fatal("exact replay was not an idempotent no-op")
	}
	if len(applier.views) != 1 || len(r.AuthorizedPeers()) != 0 {
		t.Fatal("exact replay restored invalidated peer authority")
	}
	fresh := proto.Clone(good).(*controlv1.NetmapEnvelope)
	fresh.Seq, fresh.PolicyRevision = 2, 2
	if err := r.HandleNetmap(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	if len(applier.views) != 2 || len(r.AuthorizedPeers()) != 1 {
		t.Fatal("fresh snapshot did not restore the installed peer directory")
	}
}

func TestAB12_AgentCoverage_PeerProjectionCannotMutateInstalledAuthority(t *testing.T) {
	// AB-12: a diagnostics caller must not be able to change the installed
	// peer key, addresses or direction by retaining returned slices.
	applier := &receiverRecordingApplier{}
	r := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
	env := netmapBoundFixture()
	if err := r.HandleNetmap(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	peers := r.AuthorizedPeers()
	if len(peers) != 1 || len(peers[0].Addresses) != 2 {
		t.Fatal("positive control missing peer addresses")
	}
	peers[0].NodeID = "44444444-4444-4444-8444-444444444444"
	peers[0].NodePublicKey[0] = 9
	peers[0].MayInitiateEcho = true
	peers[0].Addresses[0] = netip.MustParseAddr("192.0.2.9")
	env.GetSnapshot().Peers[0].NodePublicKey[0] = 8
	env.GetSnapshot().Peers[0].AllowedIps[1] = "fd99::9/128"
	got := r.AuthorizedPeers()
	if len(got) != 1 || got[0].NodeID != "33333333-3333-4333-8333-333333333333" || got[0].NodePublicKey != [32]byte{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2} || got[0].MayInitiateEcho || len(got[0].Addresses) != 2 || got[0].Addresses[0] != netip.MustParseAddr("100.64.0.2") || got[0].Addresses[1] != netip.MustParseAddr("fd12::2") {
		t.Fatal("caller-owned data changed installed peer authority")
	}
}

func TestAB13_AgentCoverage_DeltaCannotExtendKeyCutoffAfterClockRewind(t *testing.T) {
	// ADR-045/051: the self key stops admission at not_after minus five minutes;
	// a delta and wall-clock rewind cannot move that captured monotonic cutoff.
	mono, wall := time.Unix(1500, 0), time.Unix(1500, 0)
	env := netmapBoundFixture()
	env.GetSnapshot().Self.NodeKeyExpiresUnixS = 1860
	env.LeaseExpiresUnixS = 1560 // protocol validation caps the lease at not_after minus 5 minutes
	applier := &receiverRecordingApplier{}
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: env.NetworkId, NodeID: env.RecipientNodeId,
		SelfNodePubKey: [32]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
		Applier:        applier, MonoNow: func() time.Time { return mono }, WallNow: func() time.Time { return wall },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.HandleNetmap(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if len(applier.views) != 1 || applier.views[0].LeaseDuration != 60*time.Second {
		t.Fatal("self key margin did not shorten the snapshot lease")
	}
	mono, wall = time.Unix(1559, 0), time.Unix(1200, 0)
	delta := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: env.NetworkId, RecipientNodeId: env.RecipientNodeId,
		HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 2,
		Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true}}},
	}
	if err := r.HandleNetmap(t.Context(), delta); err != nil {
		t.Fatal(err)
	}
	if len(applier.views) != 2 || applier.views[1].LeaseDuration != time.Second || len(r.AuthorizedPeers()) != 1 {
		t.Fatal("delta extended the key cutoff or lost the valid pre-cutoff view")
	}
	mono = time.Unix(1560, 0)
	if len(r.AuthorizedPeers()) != 0 {
		t.Fatal("peer remained visible at the exact monotonic key cutoff")
	}
	r.CheckLease(t.Context())
	if !r.Status().LeaseExpired || len(applier.errors) != 1 || !errors.Is(applier.errors[0], agentnetmap.ErrLeaseExpired) {
		t.Fatal("key cutoff failed to notify the installation boundary")
	}
	if _, err := r.BuildSubscribeRequest(context.Background(), controlproto.ProtocolVersion{Major: 1}); err != nil {
		t.Fatal("expiry prevented an authenticated resubscription attempt")
	}
}

func TestAB13_AgentCoverage_PeerKeyCutoffHidesDirectoryWithoutMonitor(t *testing.T) {
	// AB-12/13: local status must not disclose expired peers between lease ticks.
	mono := time.Unix(1500, 0)
	env := netmapBoundFixture()
	env.GetSnapshot().Peers[0].NodeKeyExpiresUnixS = 1860
	applier := &receiverRecordingApplier{}
	var selfKey [32]byte
	for i := range selfKey {
		selfKey[i] = 1
	}
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: env.NetworkId, NodeID: env.RecipientNodeId, SelfNodePubKey: selfKey,
		Applier: applier, MonoNow: func() time.Time { return mono }, WallNow: func() time.Time { return time.Unix(1500, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.HandleNetmap(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	mono = time.Unix(1559, 0)
	if len(r.AuthorizedPeers()) != 1 {
		t.Fatal("unexpired peer was hidden before its cutoff")
	}
	mono = time.Unix(1560, 0)
	if len(r.AuthorizedPeers()) != 0 {
		t.Fatal("peer key margin was bypassed between monitor ticks")
	}
}

func TestAB20_AgentCoverage_LocalRPCRejectsCredentialSmuggling(t *testing.T) {
	// ADR-044, AB-21: a permitted local method must not smuggle privileged
	// operations or credential fields through an otherwise valid request.
	for name, raw := range map[string]string{
		"status-credential": `{"version":1,"method":"status","payload":{"preauth_key":"SYNTHETIC_SECRET_RPC_AUDIT"}}`,
		"down-credential":   `{"version":1,"method":"down","payload":{"preauth_key":"SYNTHETIC_SECRET_RPC_AUDIT"}}`,
		"escaped-method":    `{"version":1,"method":"status","metho\u0064":"export_keys","payload":{}}`,
		"unknown-operation": `{"version":1,"method":"export_keys","payload":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := localapi.DecodeRequest([]byte(raw))
			if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET_RPC_AUDIT") {
				t.Fatal("local request accepted smuggling or disclosed its credential")
			}
		})
	}
}
