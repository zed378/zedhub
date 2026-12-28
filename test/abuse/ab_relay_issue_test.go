package abuse_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/relayissue"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

type memKeyLoader struct {
	keys map[[relaykey.KeyIDSize]byte]relaykey.Key
}

func (m *memKeyLoader) Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error) {
	k, ok := m.keys[id]
	if !ok {
		return relaykey.Key{}, relaykey.ErrNotFound
	}
	return k, nil
}

func abIssueKey(tag byte) (relaykey.Key, [relaykey.PublicKeySize]byte, [relaykey.KeyIDSize]byte) {
	var seed [relaykey.SeedSize]byte
	for i := range seed {
		seed[i] = tag + byte(i*5+1)
	}
	k := relaykey.FromSeed(seed)
	pub, _ := k.PublicKey()
	id, _ := k.KeyID()
	return k, pub, id
}

func abNewID(t *testing.T) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func abRand32(t *testing.T) [32]byte {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return b
}

func abAudit(action, targetType string, targetID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "cli:zedhub-controller-admin",
		Action:       action,
		TargetType:   targetType,
		TargetID:     targetID,
		Outcome:      "success",
		MetadataJSON: "{}",
		OccurredAt:   now,
	}
}

func abSetupIssueEnv(t *testing.T, now int64) (*sqlite.Store, store.ID, store.ID, store.ID, store.ID, store.ID, store.ID, store.ID, *memKeyLoader, [relaykey.KeyIDSize]byte, [relaykey.PublicKeySize]byte) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ab_relay_issue.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	createNet := func(name, v4, v6 string) (store.ID, func(octet byte, nodeName string) store.ID) {
		netID := abNewID(t)
		if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID:        netID,
			Name:             name,
			IPv4Prefix:       v4,
			IPv6ULAPrefix:    v6,
			NodeKeyLifetimeS: 86400,
			NowUnix:          now,
			Audit:            abAudit(store.AuditActionNetworkCreate, "network", &netID, now),
		}); err != nil {
			t.Fatalf("CreateNetwork(%s): %v", name, err)
		}
		pepper := abRand32(t)
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		salt, tag, ver, err := store.NewPreAuthVerifierMaterial(pepper, tok)
		if err != nil {
			t.Fatal(err)
		}
		cid := abNewID(t)
		if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
			CredentialID:    cid,
			NetworkID:       netID,
			VerifierVersion: 1,
			Salt:            salt,
			LookupTag:       tag,
			Verifier:        ver,
			Reusable:        true,
			CreatedAt:       now,
			ExpiresAt:       now + 3600,
			CreatedBy:       "cli:zedhub-controller-admin",
			Audit:           abAudit("preauth_key.create", "preauth_credential", &cid, now),
		}); err != nil {
			t.Fatal(err)
		}
		var b4 [4]byte
		_, _ = fmt.Sscanf(v4, "%d.%d.%d.", &b4[0], &b4[1], &b4[2])
		enroll := func(octet byte, nodeName string) store.ID {
			ip4 := [4]byte{b4[0], b4[1], b4[2], octet}
			var ip6 [16]byte
			ip6[0], ip6[1], ip6[14], ip6[15] = 0xfd, 0x12, b4[2], octet
			res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
				NetworkID:      netID,
				ClientOpID:     []byte(name + "-" + nodeName),
				MachinePubKey:  abRand32(t),
				NodePubKey:     abRand32(t),
				NodeName:       nodeName,
				PresentedToken: tok,
				Pepper:         pepper,
				StaticIPv4:     &ip4,
				StaticIPv6:     &ip6,
				NowUnix:        now,
				RetryRetention: store.DefaultRetryRetentionSeconds,
				Audit:          abAudit("node.enroll", "node", nil, now),
			})
			if err != nil {
				t.Fatalf("EnrollNode(%s): %v", nodeName, err)
			}
			return res.Node.Node.NodeID
		}
		return netID, enroll
	}

	netA, enrollA := createNet("ab-net-a", "100.64.71.0/24", "fd12:3456:0071::/48")
	netB, enrollB := createNet("ab-net-b", "100.64.72.0/24", "fd12:3456:0072::/48")

	nodeA1 := enrollA(2, "a1")
	nodeA2 := enrollA(3, "a2")
	nodeA3 := enrollA(4, "a3")
	nodeB1 := enrollB(2, "b1")

	gid := abNewID(t)
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    netA,
		SourceNodeID: nodeA1,
		DestNodeID:   nodeA2,
		CreatedAt:    now,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        abAudit("grant.create", "echo_grant", &gid, now),
	}); err != nil {
		t.Fatal(err)
	}

	relayID := abNewID(t)
	if _, err := s.AddRelay(ctx, store.CreateRelayParams{
		RelayID:        relayID,
		Name:           "ab-relay-1",
		Hostname:       "relay-1.zhlab.test",
		TLSServerName:  "relay-1.zhlab.test",
		TCPPort:        443,
		UDPRelayPort:   0,
		UDPSTUNPort:    3478,
		IdentityPubKey: abRand32(t),
		NowUnix:        now,
		Audit:          abAudit(store.AuditActionRelayAdd, "relay", &relayID, now),
	}); err != nil {
		t.Fatal(err)
	}

	k, pub, kid := abIssueKey(0x21)
	if _, err := s.InsertPendingRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      kid,
		PublicKey:  pub,
		CreatedAt:  now,
		ActivateAt: now,
		Audit:      abAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); err != nil {
		t.Fatal(err)
	}
	kl := &memKeyLoader{keys: map[[relaykey.KeyIDSize]byte]relaykey.Key{kid: k}}
	return s, netA, netB, nodeA1, nodeA2, nodeA3, nodeB1, relayID, kl, kid, pub
}

func TestAB08_RelayIssue_RealStoreEligibilityAndSigningKey(t *testing.T) {
	ctx := context.Background()
	now := int64(1770100000)
	s, netA, _, nodeA1, nodeA2, _, _, relayID, kl, kid, pub := abSetupIssueEnv(t, now)

	curNow := now + 10
	iss, err := relayissue.New(relayissue.Config{
		Store:        s,
		Keys:         kl,
		ControllerID: abControllerID,
		Now:          func() time.Time { return time.Unix(curNow, 0) },
		Rand:         rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer iss.Close()

	req := &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{nodeA2.String()},
	}
	resp, err := iss.IssueRelayTokens(ctx, netA, nodeA1, curNow+3600, req)
	if err != nil {
		t.Fatalf("IssueRelayTokens: %v", err)
	}
	if err := controlproto.ValidateRelayTokenResponseMatchesRequest(req, resp); err != nil {
		t.Fatal(err)
	}

	v := relaytoken.NewVerifier()
	if err := v.SetState(relaytoken.State{
		Revision:     1,
		RelayID:      relayID.String(),
		ControllerID: abControllerID,
		Keys:         []relaytoken.VerificationKey{{KeyID: kid, PublicKey: pub}},
	}); err != nil {
		t.Fatal(err)
	}
	wire := resp.Results[0].Token
	if _, err := v.AdmitWithProof(wire, time.Unix(curNow+1, 0), func(relaytoken.Claims) error { return nil }); err != nil {
		t.Fatalf("issued token refused by verifier: %v", err)
	}
	if _, err := v.AdmitWithProof(wire, time.Unix(curNow+2, 0), func(relaytoken.Claims) error { return nil }); !errors.Is(err, relaytoken.ErrRefused) {
		t.Fatalf("replayed token admitted: %v", err)
	}

	// Compromise signing key: must stop issuing immediately without returning an error.
	if _, err := s.RetireRelaySigningKey(ctx, store.RetireRelaySigningKeyParams{
		KeyID:       kid,
		NowUnix:     curNow + 5,
		Compromised: true,
		Audit:       abAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, curNow+5),
	}); err != nil {
		t.Fatal(err)
	}
	req.RequestId = 2
	resp, err = iss.IssueRelayTokens(ctx, netA, nodeA1, curNow+3600, req)
	if err != nil {
		t.Fatalf("after compromise unexpected err: %v", err)
	}
	if len(resp.Results[0].Token) != 0 {
		t.Fatal("compromised key still issued a token")
	}
}

func TestAB12_RelayIssue_RefusalsRevealNoOtherNode(t *testing.T) {
	ctx := context.Background()
	now := int64(1770200000)
	s, netA, _, nodeA1, nodeA2, nodeA3, nodeB1, relayID, kl, _, _ := abSetupIssueEnv(t, now)

	iss, err := relayissue.New(relayissue.Config{
		Store:        s,
		Keys:         kl,
		ControllerID: abControllerID,
		Now:          func() time.Time { return time.Unix(now+10, 0) },
		Rand:         rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer iss.Close()

	// Disable nodeA2 so it is inactive despite the grant.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netA,
		NodeID:    nodeA2,
		ToState:   store.NodeStateDisabled,
		NowUnix:   now + 10,
		Audit:     abAudit("node.disable", "node", &nodeA2, now+10),
	}); err != nil {
		t.Fatal(err)
	}

	// Build reference empty response shape for a single target UUID slot by testing each peer
	// individually and comparing against an empty response constructed with the same RequestId/RelayId/DestNodeId.
	unknownID := abNewID(t)
	checkEmpty := func(label string, rID store.ID, target store.ID) {
		t.Helper()
		req := &controlv1.RelayTokenRequest{
			RequestId:   42,
			RelayId:     rID.String(),
			DestNodeIds: []string{target.String()},
		}
		got, err := iss.IssueRelayTokens(ctx, netA, nodeA1, now+3600, req)
		if err != nil {
			t.Fatalf("%s: unexpected error %v", label, err)
		}
		want := &controlv1.RelayTokenResponse{
			RequestId: 42,
			RelayId:   rID.String(),
			Results:   []*controlv1.RelayTokenResult{{DestNodeId: target.String()}},
		}
		gotB, _ := proto.Marshal(got)
		wantB, _ := proto.Marshal(want)
		if !bytes.Equal(gotB, wantB) {
			t.Fatalf("%s: response shape mismatch: got %x want %x", label, gotB, wantB)
		}
	}

	checkEmpty("disabled_granted_peer", relayID, nodeA2)
	checkEmpty("ungranted_same_network", relayID, nodeA3)
	checkEmpty("unknown_peer", relayID, unknownID)
	checkEmpty("cross_network_peer", relayID, nodeB1)
	checkEmpty("self_peer", relayID, nodeA1)

	// From here nodeA3 is granted, so only the state of the relay can cause a refusal.
	gid := abNewID(t)
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    netA,
		SourceNodeID: nodeA1,
		DestNodeID:   nodeA3,
		CreatedAt:    now,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        abAudit("grant.create", "echo_grant", &gid, now),
	}); err != nil {
		t.Fatal(err)
	}
	granted, err := iss.IssueRelayTokens(ctx, netA, nodeA1, now+3600, &controlv1.RelayTokenRequest{
		RequestId:   43,
		RelayId:     relayID.String(),
		DestNodeIds: []string{nodeA3.String()},
	})
	if err != nil || len(granted.Results[0].Token) == 0 {
		t.Fatalf("granted peer on an enabled relay got no token: err=%v", err)
	}
	checkEmpty("unknown_relay", abNewID(t), nodeA3)

	// Disabled relay and removed relay also give the identical empty shape.
	if _, err := s.DisableRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 11,
		Audit:   abAudit(store.AuditActionRelayDisable, "relay", &relayID, now+11),
	}); err != nil {
		t.Fatal(err)
	}
	checkEmpty("disabled_relay", relayID, nodeA3)

	if _, err := s.RemoveRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 12,
		Audit:   abAudit(store.AuditActionRelayRemove, "relay", &relayID, now+12),
	}); err != nil {
		t.Fatal(err)
	}
	checkEmpty("removed_relay", relayID, nodeA3)
}

func TestAB15_RelayIssue_CrossNetworkIsolated(t *testing.T) {
	ctx := context.Background()
	now := int64(1770300000)
	s, netA, netB, nodeA1, nodeA2, _, nodeB1, relayID, kl, _, _ := abSetupIssueEnv(t, now)

	iss, err := relayissue.New(relayissue.Config{
		Store:        s,
		Keys:         kl,
		ControllerID: abControllerID,
		Now:          func() time.Time { return time.Unix(now+10, 0) },
		Rand:         rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer iss.Close()

	// Cross-network pair from netA -> nodeB1.
	resp, err := iss.IssueRelayTokens(ctx, netA, nodeA1, now+3600, &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{nodeB1.String()},
	})
	if err != nil || len(resp.Results[0].Token) != 0 {
		t.Fatalf("netA->netB token must be empty: resp=%v err=%v", resp, err)
	}

	// Cross-network pair from netB -> nodeA1.
	resp, err = iss.IssueRelayTokens(ctx, netB, nodeB1, now+3600, &controlv1.RelayTokenRequest{
		RequestId:   2,
		RelayId:     relayID.String(),
		DestNodeIds: []string{nodeA1.String()},
	})
	if err != nil || len(resp.Results[0].Token) != 0 {
		t.Fatalf("netB->netA token must be empty: resp=%v err=%v", resp, err)
	}

	// Granted pair in netA requested under netB must be refused.
	resp, err = iss.IssueRelayTokens(ctx, netB, nodeA1, now+3600, &controlv1.RelayTokenRequest{
		RequestId:   3,
		RelayId:     relayID.String(),
		DestNodeIds: []string{nodeA2.String()},
	})
	if err != nil || len(resp.Results[0].Token) != 0 {
		t.Fatalf("netA grant requested under netB must be empty: resp=%v err=%v", resp, err)
	}
}
