package netmap

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func setupRelayMapDB(t *testing.T, nowUnix int64) (*sqlite.Store, store.ID, store.ID, store.ID) {
	t.Helper()
	ctx := context.Background()
	s, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), "hub.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "rm-net",
		IPv4Prefix:       "100.64.55.0/24",
		IPv6ULAPrefix:    "fd12:3456:0055::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin network create",
			Action:       store.AuditActionNetworkCreate,
			TargetType:   "network",
			TargetID:     &netID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		t.Fatal(err)
	}

	var pep [32]byte
	pep[0] = 0x77
	credID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("zhpa_" + "hub" + "test" + "token000000000000000000000000")
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pep, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        true,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "host command: admin preauth-key create",
		Audit: store.AuditInput{
			Actor:        "host command: admin preauth-key create",
			Action:       "preauthkey.create",
			TargetType:   "preauth_credential",
			TargetID:     &credID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		t.Fatal(err)
	}

	enroll := func(idx byte, name string) store.ID {
		var mPub, wgPub [32]byte
		mPub[0] = idx
		wgPub[0] = idx + 10
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netID,
			ClientOpID:     []byte("op-" + name),
			MachinePubKey:  mPub,
			NodePubKey:     wgPub,
			NodeName:       name,
			PresentedToken: token,
			Pepper:         pep,
			StaticIPv4:     &[4]byte{100, 64, 55, idx},
			StaticIPv6:     &[16]byte{0xfd, 0x12, 0x34, 0x56, 0x00, 0x55, 0, 0, 0, 0, 0, 0, 0, 0, 0, idx},
			NowUnix:        nowUnix,
			Audit: store.AuditInput{
				Actor:        "agent:machine-key",
				Action:       "node.enroll",
				TargetType:   "node",
				Outcome:      "success",
				MetadataJSON: "{}",
				OccurredAt:   nowUnix,
			},
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}
	node10 := enroll(1, "node-10")
	node11 := enroll(2, "node-11")
	return s, netID, node10, node11
}

func TestNetmap_RelayMapPresentOn11AbsentOn10AndDeltaFanout(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	s, netID, node10, node11 := setupRelayMapDB(t, nowUnix)

	hub, err := NewHub(HubConfig{
		Repo:         s,
		HistoryEpoch: 5,
		Now:          func() time.Time { return time.Unix(nowUnix, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Capture envelopes sent to each subscriber using hub internal initialization.
	sent10 := make(chan *controlv1.NetmapEnvelope, 8)
	sent11 := make(chan *controlv1.NetmapEnvelope, 8)

	cancel10 := startSubDirect(t, ctx, hub, netID, node10, 0, sent10)
	defer cancel10()
	cancel11 := startSubDirect(t, ctx, hub, netID, node11, 1, sent11)
	defer cancel11()

	// Both initial snapshots arrive with no relay map (revision 0).
	env10 := recvEnv(t, sent10)
	env11 := recvEnv(t, sent11)
	if env10.GetProtocolMinor() != 0 || env10.GetSnapshot().GetRelayMap() != nil {
		t.Fatalf("1.0 initial snapshot unexpected: minor=%d relay_map=%+v", env10.GetProtocolMinor(), env10.GetSnapshot().GetRelayMap())
	}
	if env11.GetProtocolMinor() != 1 || env11.GetSnapshot().GetRelayMap() != nil {
		t.Fatalf("1.1 initial snapshot with revision 0 must omit relay_map: %+v", env11.GetSnapshot().GetRelayMap())
	}

	// Add a relay: PollOnce notifies 1.1 with relay_map_update; 1.0 gets NOTHING!
	relayID := fixtureID(t, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	if _, err := s.AddRelay(ctx, store.CreateRelayParams{
		RelayID:        relayID,
		Name:           "relay-1",
		Hostname:       "relay-1.zhlab.test",
		TLSServerName:  "relay-1.zhlab.test",
		TCPPort:        443,
		UDPSTUNPort:    3478,
		IPv4Addr:       &[4]byte{198, 51, 100, 10},
		IPv6Addr:       &[16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10},
		IdentityPubKey: [32]byte{0xaa},
		NowUnix:        nowUnix + 1,
		Audit: store.AuditInput{
			Actor:        "host command: admin relay add",
			Action:       store.AuditActionRelayAdd,
			TargetType:   "relay",
			TargetID:     &relayID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix + 1,
		},
	}); err != nil {
		t.Fatalf("AddRelay: %v", err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	delta11 := recvEnv(t, sent11)
	if delta11.GetDelta() == nil || delta11.GetDelta().GetRelayMapUpdate() == nil {
		t.Fatalf("1.1 subscriber did not receive relay_map_update delta: %+v", delta11)
	}
	rm := delta11.GetDelta().GetRelayMapUpdate()
	if rm.GetRevision() != 1 || len(rm.GetRelays()) != 1 {
		t.Fatalf("unexpected relay_map_update: %+v", rm)
	}
	entry := rm.GetRelays()[0]
	if entry.GetRelayId() != relayID.String() ||
		entry.GetHostname() != "relay-1.zhlab.test" ||
		entry.GetTlsServerName() != "relay-1.zhlab.test" ||
		entry.GetTcpPort() != 443 ||
		entry.GetUdpRelayPort() != 0 ||
		entry.GetUdpStunPort() != 3478 ||
		!slices.Equal(entry.GetAddresses(), []string{"198.51.100.10", "2001:db8::a"}) {
		t.Fatalf("unexpected relay entry: %+v", entry)
	}

	// 1.0 subscriber must NOT have received any empty delta.
	select {
	case unexpected := <-sent10:
		t.Fatalf("1.0 subscriber received unexpected update on relay-only change: %+v", unexpected)
	case <-time.After(100 * time.Millisecond):
	}

	// Grant between node10 and node11: both get a delta; 1.1 delta MUST omit relay_map_update since map didn't change.
	grantID := fixtureID(t, "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      grantID,
		NetworkID:    netID,
		SourceNodeID: node10,
		DestNodeID:   node11,
		CreatedAt:    nowUnix + 2,
		CreatedBy:    "host command: admin grant add",
		Audit: store.AuditInput{
			Actor:        "host command: admin grant add",
			Action:       "grant.create",
			TargetType:   "echo_grant",
			TargetID:     &grantID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix + 2,
		},
	}); err != nil {
		t.Fatalf("CreateEchoGrant: %v", err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce(grant): %v", err)
	}

	grant10 := recvEnv(t, sent10)
	if grant10.GetDelta() == nil || grant10.GetDelta().GetRelayMapUpdate() != nil {
		t.Fatalf("1.0 grant delta unexpected: %+v", grant10)
	}
	if grant10.GetSeq() != 2 || grant10.GetBaseSeq() != 1 {
		t.Fatalf("1.0 seq=%d base=%d, want 2/1", grant10.GetSeq(), grant10.GetBaseSeq())
	}
	grant11 := recvEnv(t, sent11)
	if grant11.GetDelta() == nil || grant11.GetDelta().GetRelayMapUpdate() != nil {
		t.Fatalf("1.1 grant delta must omit unchanged relay_map_update: %+v", grant11.GetDelta().GetRelayMapUpdate())
	}
	if len(grant11.GetDelta().GetUpsertPeers()) != 1 {
		t.Fatalf("1.1 grant delta missing peer upsert: %+v", grant11.GetDelta())
	}

	// Verify fresh snapshots for the exact same database: 1.1 carries relay_map, 1.0 omits it and keeps v1 digest.
	snapIn, err := s.ReadNetworkSnapshotForNode(ctx, netID, node10)
	if err != nil {
		t.Fatal(err)
	}
	view10, err := compileSnapshotViewForVersion(snapIn, nowUnix+2, 0)
	if err != nil {
		t.Fatal(err)
	}
	view11, err := compileSnapshotViewForVersion(snapIn, nowUnix+2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if view10.GetRelayMap() != nil {
		t.Fatalf("1.0 snapshot included relay_map: %+v", view10.GetRelayMap())
	}
	if view11.GetRelayMap() == nil || view11.GetRelayMap().GetRevision() != 1 {
		t.Fatalf("1.1 snapshot missing relay_map: %+v", view11.GetRelayMap())
	}
	d10a, err := netmapdigest.AuthorizationDigest(view10)
	if err != nil {
		t.Fatal(err)
	}
	d10b, err := netmapdigest.AuthorizationDigestForVersion(view10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d10a != d10b {
		t.Fatal("1.0 digest changed")
	}
	d11, err := netmapdigest.AuthorizationDigestForVersion(view11, 1)
	if err != nil {
		t.Fatal(err)
	}
	if d11 != d10a {
		t.Fatal("the relay map changed the 1.1 authorization digest (ADR-171)")
	}
}

func startSubDirect(t *testing.T, ctx context.Context, hub *Hub, netID, nodeID store.ID, minor uint32, out chan *controlv1.NetmapEnvelope) context.CancelFunc {
	t.Helper()
	subCtx, cancel := context.WithCancel(ctx)
	sub := &subscriberState{
		networkID:     netID,
		nodeID:        nodeID,
		streamID:      uint64(minor) + 1,
		protocolMajor: 1,
		protocolMinor: minor,
		cancel:        cancel,
		sendFn: func(env *controlv1.NetmapEnvelope) error {
			out <- env
			return nil
		},
	}
	sub.mu.Lock()
	hub.subsMu.Lock()
	epoch, err := hub.claimEpoch()
	if err != nil {
		hub.subsMu.Unlock()
		sub.mu.Unlock()
		t.Fatal(err)
	}
	sub.historyEpoch = epoch
	hub.subs[nodeID] = sub
	hub.subsMu.Unlock()

	snapIn, err := hub.repo.ReadNetworkSnapshotForNode(subCtx, netID, nodeID)
	if err != nil {
		sub.mu.Unlock()
		t.Fatal(err)
	}
	nowUnix := hub.now().UTC().Unix()
	snapMsg, err := compileSnapshotViewForVersion(snapIn, nowUnix, minor)
	if err != nil {
		sub.mu.Unlock()
		t.Fatal(err)
	}
	issued, expires, err := computeSnapshotLease(nowUnix, snapIn.Recipient.ActiveKey.ExpiresAt)
	if err != nil {
		sub.mu.Unlock()
		t.Fatal(err)
	}
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     minor,
		NetworkId:         netID.String(),
		RecipientNodeId:   nodeID.String(),
		HistoryEpoch:      epoch,
		Seq:               1,
		BaseSeq:           0,
		PolicyRevision:    snapIn.PolicyRevision,
		GeneratedUnixNs:   hub.now().UTC().UnixNano(),
		LeaseIssuedUnixS:  issued,
		LeaseExpiresUnixS: expires,
		Payload:           &controlv1.NetmapEnvelope_Snapshot{Snapshot: snapMsg},
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, minor); err != nil {
		sub.mu.Unlock()
		t.Fatal(err)
	}
	out <- env
	sub.seq = 1
	sub.highWaterCommitPos = snapIn.HighWaterCommitPos
	sub.policyRevision = snapIn.PolicyRevision
	sub.lastView = snapMsg
	sub.initialized = true
	sub.mu.Unlock()
	return cancel
}

func recvEnv(t *testing.T, ch <-chan *controlv1.NetmapEnvelope) *controlv1.NetmapEnvelope {
	t.Helper()
	select {
	case env := <-ch:
		return env
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for netmap envelope")
		return nil
	}
}

func TestStreamNetmap_RejectsSubscriptionMinorMismatchAndUnsupported(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")
	repo := &staticSnapshotRepo{
		snap: &store.NetmapSnapshotInput{
			Recipient:          recA,
			PolicyRevision:     1,
			HighWaterCommitPos: 0,
		},
	}
	h, err := NewHub(HubConfig{
		Repo:         repo,
		HistoryEpoch: 7,
		Now:          func() time.Time { return time.Unix(1000, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}
	dummySender := &transport.SubscriberSender{}
	for _, tc := range []struct {
		name      string
		sessMinor uint32
		reqMinor  uint32
		wantCode  codes.Code
	}{
		{"sess_10_req_11", 0, 1, codes.InvalidArgument},
		{"sess_11_req_10", 1, 0, codes.InvalidArgument},
		{"sess_12", 2, 2, codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &transport.AuthenticatedSession{
				StreamID:        1,
				NetworkID:       netA.String(),
				NodeID:          idA.String(),
				SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: tc.sessMinor},
			}
			req := &controlv1.SubscribeNetmapRequest{
				ProtocolMajor: 1,
				ProtocolMinor: tc.reqMinor,
			}
			err := h.StreamNetmap(t.Context(), sess, req, dummySender)
			if status.Code(err) != tc.wantCode {
				t.Fatalf("StreamNetmap(%s) err = %v, want %v", tc.name, err, tc.wantCode)
			}
		})
	}
}

func TestCheckRelayMapSuccessor(t *testing.T) {
	relayMap := func(rev uint64, host string) *controlv1.RelayMap {
		return &controlv1.RelayMap{Revision: rev, Relays: []*controlv1.RelayEntry{{Hostname: host}}}
	}
	for _, tc := range []struct {
		name       string
		prev, next *controlv1.RelayMap
		want       codes.Code
	}{
		{"first", nil, relayMap(1, "a.test"), codes.OK},
		{"unchanged", relayMap(2, "a.test"), relayMap(2, "a.test"), codes.OK},
		{"newer", relayMap(2, "a.test"), relayMap(3, "b.test"), codes.OK},
		{"older", relayMap(2, "a.test"), relayMap(1, "a.test"), codes.Internal},
		{"removed", relayMap(2, "a.test"), nil, codes.Internal},
		{"changed_without_revision", relayMap(2, "a.test"), relayMap(2, "b.test"), codes.Aborted},
	} {
		if got := status.Code(checkRelayMapSuccessor(tc.prev, tc.next)); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
