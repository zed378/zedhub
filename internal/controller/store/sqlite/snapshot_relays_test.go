package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestSQLite_ReadNetworkSnapshotIncludesRelayMapFromSameTx(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	const nowUnix = int64(1770000000)

	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "snap-relay-net",
		IPv4Prefix:       "100.64.42.0/24",
		IPv6ULAPrefix:    "fd12:3456:0042::/48",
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
		t.Fatalf("CreateNetwork: %v", err)
	}

	var pep [32]byte
	pep[0] = 0x55
	credID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("zhpa_" + "syn" + "thetic" + "token0000000000000000000000")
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
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "host command: admin preauth-key create",
		Audit: store.AuditInput{
			Actor:        "host command: admin preauth-key create",
			Action:       "preauth_key.create",
			TargetType:   "preauth_credential",
			TargetID:     &credID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	var mPub, wgPub [32]byte
	mPub[0] = 1
	wgPub[0] = 2
	enrolled, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("op-snap-relay"),
		MachinePubKey:  mPub,
		NodePubKey:     wgPub,
		NodeName:       "node-a",
		PresentedToken: token,
		Pepper:         pep,
		StaticIPv4:     &[4]byte{100, 64, 42, 1},
		StaticIPv6:     &[16]byte{0xfd, 0x12, 0x34, 0x56, 0x00, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		NowUnix:        nowUnix,
		Audit: store.AuditInput{
			Actor:        "agent:machine-key",
			Action:       "node.enroll",
			TargetType:   "node",
			TargetID:     &nodeID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	nodeID = enrolled.Node.Node.NodeID

	// Before any relay is configured, RelayMap revision must be 0 and empty.
	snap0, err := s.ReadNetworkSnapshotForNodeAt(ctx, netID, nodeID, nowUnix)
	if err != nil {
		t.Fatalf("ReadNetworkSnapshotForNodeAt (initial): %v", err)
	}
	if snap0.RelayMap == nil {
		t.Fatal("expected non-nil RelayMap on snapshot input")
	}
	if snap0.RelayMap.Revision != 0 || len(snap0.RelayMap.Relays) != 0 {
		t.Fatalf("initial RelayMap = %+v, want revision 0 and empty slice", snap0.RelayMap)
	}

	// Add two enabled relays out of ID order and one disabled relay.
	relayHigh, err := store.ParseID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	relayLow, err := store.ParseID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	relayDis, err := store.ParseID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		id   store.ID
		name string
		key  byte
		v4   *[4]byte
		v6   *[16]byte
	}{
		{relayHigh, "relay-high", 0x11, &[4]byte{198, 51, 100, 2}, nil},
		{relayLow, "relay-low", 0x22, &[4]byte{198, 51, 100, 1}, &[16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		{relayDis, "relay-dis", 0x33, nil, nil},
	} {
		idKey := [32]byte{r.key}
		idCopy := r.id
		if _, err := s.AddRelay(ctx, store.CreateRelayParams{
			RelayID:        r.id,
			Name:           r.name,
			Hostname:       r.name + ".zhlab.test",
			TLSServerName:  r.name + ".zhlab.test",
			TCPPort:        443,
			UDPSTUNPort:    3478,
			IPv4Addr:       r.v4,
			IPv6Addr:       r.v6,
			IdentityPubKey: idKey,
			NowUnix:        nowUnix + 1,
			Audit: store.AuditInput{
				Actor:        "host command: admin relay add",
				Action:       store.AuditActionRelayAdd,
				TargetType:   "relay",
				TargetID:     &idCopy,
				Outcome:      "success",
				MetadataJSON: "{}",
				OccurredAt:   nowUnix + 1,
			},
		}); err != nil {
			t.Fatalf("AddRelay(%s): %v", r.name, err)
		}
	}
	if _, err := s.DisableRelay(ctx, store.RelayStateParams{
		RelayID: relayDis,
		NowUnix: nowUnix + 2,
		Audit: store.AuditInput{
			Actor:        "host command: admin relay disable",
			Action:       store.AuditActionRelayDisable,
			TargetType:   "relay",
			TargetID:     &relayDis,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix + 2,
		},
	}); err != nil {
		t.Fatalf("DisableRelay: %v", err)
	}

	snap1, err := s.ReadNetworkSnapshotForNode(ctx, netID, nodeID)
	if err != nil {
		t.Fatalf("ReadNetworkSnapshotForNode (after relays): %v", err)
	}
	if snap1.RelayMap == nil {
		t.Fatal("expected non-nil RelayMap")
	}
	if snap1.RelayMap.Revision != 4 {
		t.Fatalf("RelayMap.Revision = %d, want 4", snap1.RelayMap.Revision)
	}
	if len(snap1.RelayMap.Relays) != 2 {
		t.Fatalf("len(RelayMap.Relays) = %d, want 2", len(snap1.RelayMap.Relays))
	}
	if snap1.RelayMap.Relays[0].RelayID != relayLow || snap1.RelayMap.Relays[1].RelayID != relayHigh {
		t.Fatalf("relays not sorted by relay_id: %v, %v", snap1.RelayMap.Relays[0].RelayID, snap1.RelayMap.Relays[1].RelayID)
	}

	// Verify ReadNetworkSnapshotForNodeAt returns the exact same RelayMap.
	snap1At, err := s.ReadNetworkSnapshotForNodeAt(ctx, netID, nodeID, nowUnix+2)
	if err != nil {
		t.Fatalf("ReadNetworkSnapshotForNodeAt (after relays): %v", err)
	}
	if snap1At.RelayMap == nil || snap1At.RelayMap.Revision != snap1.RelayMap.Revision || len(snap1At.RelayMap.Relays) != 2 {
		t.Fatalf("ReadNetworkSnapshotForNodeAt RelayMap mismatch: %+v", snap1At.RelayMap)
	}
	if snap1At.PolicyRevision != snap1.PolicyRevision {
		t.Fatalf("PolicyRevision mismatch: %d vs %d", snap1At.PolicyRevision, snap1.PolicyRevision)
	}
}
