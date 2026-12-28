package challenge

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func setupHandlerFixture(t *testing.T) (*sqlite.Store, store.ID, pepper.Secret, *fakeMonotonicClock, *Handler) {
	t.Helper()
	ctx := context.Background()
	s, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	clk := newFakeMonotonicClock()
	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := clk.Now().UTC().Unix()
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "chal-net",
		IPv4Prefix:       "100.64.80.0/24",
		IPv6ULAPrefix:    "fd12:3456:0080::/48",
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

	var pepBytes [pepper.Size]byte
	if _, err := rand.Read(pepBytes[:]); err != nil {
		t.Fatal(err)
	}
	pep := pepper.FromBytes(pepBytes)
	h, err := NewHandler(HandlerConfig{
		ControllerID: "ctrl.test",
		Repo:         s,
		Pepper:       pep,
		MonoNow:      clk.Now,
		WallNow:      clk.Now,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return s, netID, pep, clk, h
}

func createTestPreAuthKey(t *testing.T, s *sqlite.Store, netID store.ID, pep pepper.Secret, reusable bool, expiresAt int64) string {
	t.Helper()
	key, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	wire := key.WireValue()
	pepBytes, ok := pep.Bytes()
	if !ok {
		t.Fatal("missing pepper")
	}
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepBytes, []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	cid, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := expiresAt - 3600
	if _, err := s.CreatePreAuthCredential(context.Background(), store.CreatePreAuthCredentialParams{
		CredentialID:    cid,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        reusable,
		CreatedAt:       nowUnix,
		ExpiresAt:       expiresAt,
		CreatedBy:       "host command: admin preauth-key create",
		Audit: store.AuditInput{
			Actor:        "host command: admin preauth-key create",
			Action:       "preauth_key.create",
			TargetType:   "preauth_credential",
			TargetID:     &cid,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		t.Fatal(err)
	}
	return wire
}

func signTranscriptFromChallenge(
	t *testing.T,
	priv ed25519.PrivateKey,
	pub [32]byte,
	ch *controlv1.MachineChallenge,
	op controlv1.MachineChallengeOperation,
	netID, nodeID string,
) []byte {
	t.Helper()
	var nonce [controlproto.NonceSize]byte
	var attemptID [controlproto.AttemptIDSize]byte
	var bootEpoch [controlproto.BootEpochSize]byte
	copy(nonce[:], ch.GetNonce())
	copy(attemptID[:], ch.GetAttemptId())
	copy(bootEpoch[:], ch.GetControllerBootEpoch())

	tr, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: pub,
		BootEpoch:     bootEpoch,
		ControllerID:  ch.GetControllerId(),
		NetworkID:     netID,
		NodeID:        nodeID,
		Operation:     op,
		SelectedMajor: ch.GetSelectedMajor(),
		SelectedMinor: ch.GetSelectedMinor(),
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscript: %v", err)
	}
	return ed25519.Sign(priv, tr)
}

func TestHandler_IssueChallengeAfterHandshakeEnds(t *testing.T) {
	ledger, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test"})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{ledger: ledger}
	pub, _ := testEd25519Key(t)
	in := transport.IssueChallengeInput{
		StreamID: 1, SelectedVersion: controlproto.ProtocolVersion{Major: 1},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: pub[:], NetworkId: testNetUUID,
			Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		},
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, tc := range []struct {
		ctx  context.Context
		want codes.Code
	}{
		{canceled, codes.Canceled},
		{expired, codes.DeadlineExceeded},
	} {
		ch, err := h.IssueChallenge(tc.ctx, in)
		if ch != nil || status.Code(err) != tc.want {
			t.Errorf("challenge issued=%t, code=%v, want no challenge and %v", ch != nil, status.Code(err), tc.want)
		}
	}
	if got := ledger.Metrics(); got.IssuedTotal != 0 || got.ActiveEntries != 0 {
		t.Fatalf("ended handshakes used ledger capacity: %+v", got)
	}
}

func TestHandler_EnrollRetryAndAuthenticateLifecycle(t *testing.T) {
	ctx := context.Background()
	s, netID, pep, clk, h := setupHandlerFixture(t)
	keyWire := createTestPreAuthKey(t, s, netID, pep, false, clk.Now().UTC().Unix()+3600)

	mPub, mPriv := testEd25519Key(t)
	wgPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wgPub [32]byte
	copy(wgPub[:], wgPriv.PublicKey().Bytes())

	// 1. Invalid ENROLL signature leaves single-use pre-auth key unconsumed.
	chBad, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        1,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        netID.String(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge 1: %v", err)
	}
	badSig := make([]byte, 64)
	if _, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        1,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chBad.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        badSig,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
			PreauthKey:    []byte(keyWire),
			NodePublicKey: wgPub[:],
			ClientOpId:    []byte("op-1"),
		},
	}, nil); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad ENROLL proof err = %v, want Unauthenticated", err)
	}

	// 2. Valid ENROLL with fresh challenge succeeds and consumes single-use key.
	chOK, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        2,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        netID.String(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge 2: %v", err)
	}
	sigOK := signTranscriptFromChallenge(t, mPriv, mPub, chOK, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, netID.String(), "")
	res, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        2,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chOK.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sigOK,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
			PreauthKey:    []byte(keyWire),
			NodePublicKey: wgPub[:],
			ClientOpId:    []byte("op-1"),
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndEnroll failed: %v", err)
	}
	if res.Self.GetNetworkId() != netID.String() || len(res.Self.GetAddresses()) != 2 {
		t.Fatalf("unexpected EnrollAuthResult Self: %+v", res.Self)
	}
	nodeIDStr := res.Self.GetNodeId()

	// 3. Identity-bound retry with fresh challenge + same tuple succeeds without re-consuming key.
	chRetry, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        3,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        netID.String(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge retry: %v", err)
	}
	sigRetry := signTranscriptFromChallenge(t, mPriv, mPub, chRetry, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, netID.String(), "")
	resRetry, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        3,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chRetry.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sigRetry,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
			PreauthKey:    []byte(keyWire),
			NodePublicKey: wgPub[:],
			ClientOpId:    []byte("op-1"),
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndEnroll retry failed: %v", err)
	}
	if resRetry.Self.GetNodeId() != nodeIDStr {
		t.Fatalf("retry node_id = %s, want %s", resRetry.Self.GetNodeId(), nodeIDStr)
	}

	// 4. AUTHENTICATE succeeds for active node.
	chAuth, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        4,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge auth: %v", err)
	}
	sigAuth := signTranscriptFromChallenge(t, mPriv, mPub, chAuth, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), nodeIDStr)
	sess, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        4,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId:        chAuth.GetAttemptId(),
			MachinePublicKey: mPub[:],
			Signature:        sigAuth,
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
			SelectedMajor:    1,
			SelectedMinor:    0,
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndConsumeProof failed: %v", err)
	}
	if sess.NodeID != nodeIDStr || sess.NetworkID != netID.String() {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// 5. Advance past attempt TTL so per-machine cap resets, then reject SHA-256(T) pre-hashed signature.
	clk.Advance(DefaultAttemptTTL + time.Second)
	chHash, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        5,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge hash: %v", err)
	}
	var n5 [32]byte
	var a5 [16]byte
	var e5 [16]byte
	copy(n5[:], chHash.GetNonce())
	copy(a5[:], chHash.GetAttemptId())
	copy(e5[:], chHash.GetControllerBootEpoch())
	tr5, _ := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce: n5, AttemptID: a5, MachinePubKey: mPub, BootEpoch: e5,
		ControllerID: chHash.GetControllerId(), NetworkID: netID.String(), NodeID: nodeIDStr,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1, SelectedMinor: 0,
	})
	digest := sha256.Sum256(tr5)
	sigHashed := ed25519.Sign(mPriv, digest[:])
	if _, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID: 5, SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId: chHash.GetAttemptId(), MachinePublicKey: mPub[:], Signature: sigHashed,
			Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId: netID.String(), NodeId: nodeIDStr, SelectedMajor: 1, SelectedMinor: 0,
		},
	}, nil); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("SHA-256(T) signature accepted or wrong err: %v", err)
	}

	// 6. Disable node -> valid Ed25519 proof denied PermissionDenied.
	parsedNodeID, _ := store.ParseID(nodeIDStr)
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    parsedNodeID,
		ToState:   store.NodeStateDisabled,
		NowUnix:   clk.Now().UTC().Unix() + 1,
		Audit: store.AuditInput{
			Actor: "host command: admin node disable", Action: "node.disable", TargetType: "node",
			TargetID: &parsedNodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: clk.Now().UTC().Unix() + 1,
		},
	}); err != nil {
		t.Fatalf("TransitionNodeState(disabled): %v", err)
	}
	chDis, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID: 6, SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(), NodeId: nodeIDStr,
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge dis: %v", err)
	}
	sigDis := signTranscriptFromChallenge(t, mPriv, mPub, chDis, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), nodeIDStr)
	if _, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID: 6, SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId: chDis.GetAttemptId(), MachinePublicKey: mPub[:], Signature: sigDis,
			Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId: netID.String(), NodeId: nodeIDStr, SelectedMajor: 1, SelectedMinor: 0,
		},
	}, nil); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("disabled node auth err = %v, want PermissionDenied", err)
	}

	// 7. Re-enable node, then advance wall clock past node-key expiry (86400s) -> denied PermissionDenied.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    parsedNodeID,
		ToState:   store.NodeStateActive,
		NowUnix:   clk.Now().UTC().Unix() + 2,
		Audit: store.AuditInput{
			Actor: "host command: admin node enable", Action: "node.enable", TargetType: "node",
			TargetID: &parsedNodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: clk.Now().UTC().Unix() + 2,
		},
	}); err != nil {
		t.Fatalf("TransitionNodeState(active): %v", err)
	}
	clk.Advance(86401 * time.Second)
	chExp, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID: 7, SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(), NodeId: nodeIDStr,
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge exp: %v", err)
	}
	sigExp := signTranscriptFromChallenge(t, mPriv, mPub, chExp, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), nodeIDStr)
	if _, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID: 7, SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId: chExp.GetAttemptId(), MachinePublicKey: mPub[:], Signature: sigExp,
			Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId: netID.String(), NodeId: nodeIDStr, SelectedMajor: 1, SelectedMinor: 0,
		},
	}, nil); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expired node key auth err = %v, want PermissionDenied", err)
	}
}
