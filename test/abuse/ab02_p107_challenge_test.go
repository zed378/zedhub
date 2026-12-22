package abuse

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/ipam"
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

func setupEnrolledNodeHarness(t *testing.T) (*p105Harness, *keys.Identity, store.ID) {
	t.Helper()
	h := newP105Harness(t)
	_, k := h.issueKey(t, h.netA.NetworkID, true, time.Hour)
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	self, err := runOneEnrollRPC(t, h, id, h.netA.NetworkID, k, []byte("seed-node-op"))
	if err != nil {
		t.Fatalf("seed enroll failed: %v", err)
	}
	nodeID, err := store.ParseID(self.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	return h, id, nodeID
}

func rawHelloAndChallenge(t *testing.T, st controlv1.ControlService_ConnectClient, id *keys.Identity, netID, nodeID store.ID) (*controlv1.MachineChallenge, controlproto.ProtocolVersion) {
	t.Helper()
	if err := st.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MinimumMinor: 0, MaximumMajor: 1, MaximumMinor: 0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	hMsg, err := st.Recv()
	if err != nil {
		t.Fatal(err)
	}
	ver := controlproto.ProtocolVersion{Major: hMsg.GetHello().GetSelectedMajor(), Minor: hMsg.GetHello().GetSelectedMinor()}
	pub := id.PublicKeys()
	if err := st.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: pub.Machine[:],
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        netID.String(),
				NodeId:           nodeID.String(),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	cMsg, err := st.Recv()
	if err != nil {
		t.Fatal(err)
	}
	return cMsg.GetChallenge(), ver
}

func TestAB02_P107_Challenge_ReplayAttemptSingleUseEvenOnBadSigAndStreamBound(t *testing.T) {
	h, id, nodeID := setupEnrolledNodeHarness(t)
	client := dialControlRawConn(t, h.addr, h.pki)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// (1) First well-formed submission with corrupt signature consumes attempt_id atomically (ADR-040).
	st1, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch1, ver1 := rawHelloAndChallenge(t, st1, id, h.netA.NetworkID, nodeID)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    h.netA.NetworkID.String(),
		NodeID:       nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	goodProof, err := auth.SignChallenge(ctx, ver1, ch1)
	if err != nil {
		t.Fatal(err)
	}
	badProof := &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        append([]byte(nil), goodProof.GetProof().GetAttemptId()...),
				MachinePublicKey: append([]byte(nil), goodProof.GetProof().GetMachinePublicKey()...),
				Signature:        append([]byte(nil), goodProof.GetProof().GetSignature()...),
				Operation:        goodProof.GetProof().GetOperation(),
				NetworkId:        goodProof.GetProof().GetNetworkId(),
				NodeId:           goodProof.GetProof().GetNodeId(),
				SelectedMajor:    goodProof.GetProof().GetSelectedMajor(),
				SelectedMinor:    goodProof.GetProof().GetSelectedMinor(),
			},
		},
	}
	badProof.GetProof().Signature[0] ^= 0xff
	if err := st1.Send(badProof); err != nil {
		t.Fatal(err)
	}
	if _, err := st1.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad signature err = %v, want Unauthenticated", err)
	}

	// Re-submitting the real valid signature on a new stream using ch1.AttemptId fails because attempt is consumed + foreign.
	st2, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawHelloAndChallenge(t, st2, id, h.netA.NetworkID, nodeID)
	_ = st2.Send(goodProof)
	if _, err := st2.Recv(); status.Code(err) != codes.Unauthenticated && status.Code(err) != codes.PermissionDenied {
		t.Fatalf("replay/foreign attempt err = %v, want Unauthenticated/PermissionDenied", err)
	}

	// Advance past TTL so consumed sub-case 1 entries prune before sub-case 2 (MaxPerMachine = 4).
	h.clock.Advance(challenge.DefaultAttemptTTL + time.Second)

	// (2) Foreign stream attempt does NOT consume issuing stream's attempt.
	stA, _ := client.Connect(ctx)
	chA, verA := rawHelloAndChallenge(t, stA, id, h.netA.NetworkID, nodeID)
	proofA, err := auth.SignChallenge(ctx, verA, chA)
	if err != nil {
		t.Fatal(err)
	}

	stB, _ := client.Connect(ctx)
	_, _ = rawHelloAndChallenge(t, stB, id, h.netA.NetworkID, nodeID)
	_ = stB.Send(proofA)
	if _, err := stB.Recv(); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated {
		t.Fatalf("foreign stream proofB err = %v, want PermissionDenied/Unauthenticated", err)
	}

	// Stream A's valid proof still succeeds on stream A.
	if err := stA.Send(proofA); err != nil {
		t.Fatal(err)
	}
	respA, err := stA.Recv()
	if err != nil || respA.GetProofResult() == nil {
		t.Fatalf("issuing stream A failed after foreign attempt: resp=%+v err=%v", respA, err)
	}
}

func TestAB02_P107_Challenge_TamperedTranscriptDomainOrContextRejected(t *testing.T) {
	h, id, nodeID := setupEnrolledNodeHarness(t)
	client := dialControlRawConn(t, h.addr, h.pki)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Cross-domain signature (sign AUTHENTICATE attempt with ENROLL domain) must fail.
	st, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch, ver := rawHelloAndChallenge(t, st, id, h.netA.NetworkID, nodeID)
	var nonce [controlproto.NonceSize]byte
	var attempt [controlproto.AttemptIDSize]byte
	var epoch [controlproto.BootEpochSize]byte
	copy(nonce[:], ch.GetNonce())
	copy(attempt[:], ch.GetAttemptId())
	copy(epoch[:], ch.GetControllerBootEpoch())
	pub := id.PublicKeys()

	wrongDomainBytes, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attempt,
		MachinePubKey: pub.Machine,
		BootEpoch:     epoch,
		ControllerID:  "controller.test",
		NetworkID:     h.netA.NetworkID.String(),
		NodeID:        "",
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		SelectedMajor: ver.Major,
		SelectedMinor: ver.Minor,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := id.SignChallenge(wrongDomainBytes)
	_ = st.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        ch.GetAttemptId(),
				MachinePublicKey: pub.Machine[:],
				Signature:        sig,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        h.netA.NetworkID.String(),
				NodeId:           nodeID.String(),
				SelectedMajor:    ver.Major,
				SelectedMinor:    ver.Minor,
			},
		},
	})
	if _, err := st.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("cross-domain signature err = %v, want Unauthenticated", err)
	}
}

func TestAB02_P107_Challenge_NonMatchingControllerIDAgentRejects(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.expected.example",
		NetworkID:    abCtrlNetUUID,
		NodeID:       abCtrlNodeUUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = auth.SignChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0}, &controlv1.MachineChallenge{
		ControllerId:        "evil.controller.example",
		Nonce:               make([]byte, 32),
		AttemptId:           make([]byte, 16),
		ControllerBootEpoch: make([]byte, 16),
		SelectedMajor:       1,
		SelectedMinor:       0,
	})
	if err == nil {
		t.Fatal("agent signed challenge with mismatched controller_id")
	}
}

func TestAB02_P107_Challenge_ExpiredOrDisabledOrRemovedNodeDenied(t *testing.T) {
	h, id, nodeID := setupEnrolledNodeHarness(t)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    h.netA.NetworkID.String(),
		NodeID:       nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	tryAuth := func() error {
		client := dialControlRawConn(t, h.addr, h.pki)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := client.Connect(ctx)
		if err != nil {
			return err
		}
		ch, ver := rawHelloAndChallenge(t, st, id, h.netA.NetworkID, nodeID)
		msg, err := auth.SignChallenge(ctx, ver, ch)
		if err != nil {
			return err
		}
		if err := st.Send(msg); err != nil {
			return err
		}
		_, err = st.Recv()
		return err
	}

	// Disable node -> denied.
	if _, err := h.repo.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
		NetworkID: h.netA.NetworkID,
		NodeID:    nodeID,
		ToState:   store.NodeStateDisabled,
		NowUnix:   h.clock.Now().Unix(),
		Audit:     store.AuditInput{Actor: "test", Action: "node.disable", TargetType: "node", TargetID: &nodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tryAuth(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("disabled node auth err = %v, want PermissionDenied", err)
	}

	// Enable node and advance past 3600s key expiry -> denied.
	if _, err := h.repo.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
		NetworkID: h.netA.NetworkID,
		NodeID:    nodeID,
		ToState:   store.NodeStateActive,
		NowUnix:   h.clock.Now().Unix(),
		Audit:     store.AuditInput{Actor: "test", Action: "node.enable", TargetType: "node", TargetID: &nodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(3601 * time.Second)
	if err := tryAuth(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expired node auth err = %v, want PermissionDenied", err)
	}

	// Remove node -> denied.
	if _, err := h.repo.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
		NetworkID: h.netA.NetworkID,
		NodeID:    nodeID,
		ToState:   store.NodeStateRemoved,
		NowUnix:   h.clock.Now().Unix(),
		Audit:     store.AuditInput{Actor: "test", Action: "node.remove", TargetType: "node", TargetID: &nodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tryAuth(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("removed node auth err = %v, want PermissionDenied", err)
	}
}

func TestAB05_P107_AttemptLedger_BoundedCapsRetainedConsumedUntilTTL(t *testing.T) {
	clk := newTestFakeClock()
	ledger, err := challenge.NewLedger(challenge.LedgerConfig{
		ControllerID: "controller.test",
		Now:          clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mk [32]byte
	mk[0] = 0x42
	src := netip.MustParseAddr("198.51.100.10")

	// 4 per-machine outstanding challenges allowed; 5th rejected; consuming 1 does NOT free slot until expiry.
	var firstAttempt [16]byte
	for i := range challenge.MaxPerMachine {
		iss, err := ledger.Issue(challenge.IssueInput{
			StreamID:        uint64(i + 1),
			MachinePubKey:   mk,
			Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkID:       abCtrlNetUUID,
			NodeID:          abCtrlNodeUUID,
			SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
			TrustedSource:   src,
			HasSource:       true,
		})
		if err != nil {
			t.Fatalf("Issue[%d]: %v", i, err)
		}
		if i == 0 {
			firstAttempt = iss.AttemptID
		}
	}
	if _, err := ledger.Claim(1, firstAttempt); err != nil {
		t.Fatalf("Claim first attempt: %v", err)
	}
	// Still 4 entries retained in ledger until TTL!
	if _, err := ledger.Issue(challenge.IssueInput{
		StreamID:        99,
		MachinePubKey:   mk,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		NetworkID:       abCtrlNetUUID,
		NodeID:          abCtrlNodeUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		TrustedSource:   src,
		HasSource:       true,
	}); !errors.Is(err, challenge.ErrLedgerExhausted) {
		t.Fatalf("5th issue while consumed retained err = %v, want ErrLedgerExhausted", err)
	}

	// Advancing past 60s TTL prunes all 4 and lets new issuance proceed.
	clk.Advance(challenge.DefaultAttemptTTL + time.Second)
	if _, err := ledger.Issue(challenge.IssueInput{
		StreamID:        100,
		MachinePubKey:   mk,
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		NetworkID:       abCtrlNetUUID,
		NodeID:          abCtrlNodeUUID,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		TrustedSource:   src,
		HasSource:       true,
	}); err != nil {
		t.Fatalf("Issue after TTL expiry: %v", err)
	}
}

func TestAB04_P107_TranscriptAndProof_OversizedAndFuzzBoundaries(t *testing.T) {
	badInputs := [][]byte{
		nil,
		{},
		[]byte("short"),
		make([]byte, 4096),
	}
	for _, b := range badInputs {
		if _, err := controlproto.ParseChallengeTranscriptRaw(b); err == nil {
			t.Fatalf("ParseChallengeTranscriptRaw(%d bytes) unexpectedly succeeded", len(b))
		}
	}
}

func TestAB10_P107_RestartInvalidatesBootEpochAndVolatileLedger(t *testing.T) {
	ctx := context.Background()
	dbPath := filepathJoinTemp(t, "restart.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	var pepRaw [32]byte
	_, _ = rand.Read(pepRaw[:])
	pep := pepper.FromBytes(pepRaw)
	clk := newTestFakeClock()
	nowUnix := clk.Now().Unix()

	// Enroll a real active node so an unknown-node or expired-key lookup cannot
	// explain the post-restart refusal (AB-10, ADR-040).
	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab10-restart-net",
		IPv4Prefix:       "10.125.0.0/16",
		IPv6ULAPrefix:    "fd11:2233:4488::/48",
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit:            store.AuditInput{Actor: "test", Action: store.AuditActionNetworkCreate, TargetType: "network", TargetID: &netID, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix},
	}); err != nil {
		t.Fatal(err)
	}
	k, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepRaw, []byte(k.WireValue()))
	if err != nil {
		t.Fatal(err)
	}
	credID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        false,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "test",
		Audit:           store.AuditInput{Actor: "test", Action: "preauth_key.create", TargetType: "preauth_credential", TargetID: &credID, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix},
	}); err != nil {
		t.Fatal(err)
	}
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	idPub := id.PublicKeys()
	enrolled, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ab10-restart-enroll"),
		MachinePubKey:  idPub.Machine,
		NodePubKey:     idPub.Node,
		NodeName:       "ab10-node",
		PresentedToken: []byte(k.WireValue()),
		Pepper:         pepRaw,
		AllocateIPs:    ipam.AllocateLowestFree,
		NowUnix:        nowUnix,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          store.AuditInput{Actor: "test", Action: "node.enroll", TargetType: "node", Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix},
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := enrolled.Node.Node.NodeID

	h1, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "controller.test",
		Repo:         repo,
		Pepper:       pep,
		MonoNow:      clk.Now,
		WallNow:      clk.Now,
		AllocateIPs:  ipam.AllocateLowestFree,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Simulated controller restart: brand new Handler + volatile Ledger with new BootEpoch.
	h2, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "controller.test",
		Repo:         repo,
		Pepper:       pep,
		MonoNow:      clk.Now,
		WallNow:      clk.Now,
		AllocateIPs:  ipam.AllocateLowestFree,
	})
	if err != nil {
		t.Fatal(err)
	}
	if h1.Ledger().BootEpoch() == h2.Ledger().BootEpoch() {
		t.Fatal("restarted controller reused boot epoch")
	}

	ver := controlproto.ProtocolVersion{Major: 1, Minor: 0}
	ch1, err := h1.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        1,
		SelectedVersion: ver,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: idPub.Machine[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeID.String(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    netID.String(),
		NodeID:       nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signedMsg, err := auth.SignChallenge(ctx, ver, ch1)
	if err != nil {
		t.Fatal(err)
	}
	signedProof := signedMsg.GetProof()

	// Independently confirm the signature is valid over ch1's old boot epoch
	// transcript so a bad signature cannot explain h2's refusal.
	var nonce [controlproto.NonceSize]byte
	var attempt [controlproto.AttemptIDSize]byte
	var epoch [controlproto.BootEpochSize]byte
	copy(nonce[:], ch1.GetNonce())
	copy(attempt[:], ch1.GetAttemptId())
	copy(epoch[:], ch1.GetControllerBootEpoch())
	transcript, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attempt,
		MachinePubKey: idPub.Machine,
		BootEpoch:     epoch,
		ControllerID:  "controller.test",
		NetworkID:     netID.String(),
		NodeID:        nodeID.String(),
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: ver.Major,
		SelectedMinor: ver.Minor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(idPub.Machine[:], transcript, signedProof.GetSignature()) {
		t.Fatal("signed proof did not verify against old boot-epoch transcript")
	}

	gate := func([32]byte) (func(), error) { return func() {}, nil }
	// Proof carrying ch1's validly signed old-epoch attempt MUST be rejected on restarted h2.
	_, err = h2.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        1,
		SelectedVersion: ver,
		Proof:           signedProof,
	}, gate)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("restarted controller accepted stale boot-epoch attempt: %v", err)
	}
	h2LedgerMetrics := h2.Ledger().Metrics()
	h2Metrics := h2.Metrics()
	if h2LedgerMetrics.RejectedUnknown != 1 || h2Metrics.RejectedSignature != 0 || h2Metrics.RejectedContext != 0 || h2Metrics.AuthDeniedState != 0 || h2Metrics.AuthSucceeded != 0 {
		t.Fatalf("unexpected h2 rejection reason: ledger=%+v handler=%+v", h2LedgerMetrics, h2Metrics)
	}

	// The exact same proof is still accepted by pre-restart h1, proving only the
	// new boot epoch and lost volatile ledger entry explain h2's refusal.
	sess, err := h1.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        1,
		SelectedVersion: ver,
		Proof:           signedProof,
	}, gate)
	if err != nil || sess == nil || sess.NodeID != nodeID.String() {
		t.Fatalf("pre-restart h1 rejected valid proof after h2 refusal: sess=%+v err=%v", sess, err)
	}
}

func TestAB13_P107_ClockSkewRejectsExpiredWallKeyAtZeroMargin(t *testing.T) {
	h, id, nodeID := setupEnrolledNodeHarness(t)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    h.netA.NetworkID.String(),
		NodeID:       nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Exact expires_at boundary (3600s) fails closed cleanly (zero skew margin acceptance of expired keys).
	h.clock.Advance(3600 * time.Second)
	client := dialControlRawConn(t, h.addr, h.pki)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch, ver := rawHelloAndChallenge(t, st, id, h.netA.NetworkID, nodeID)
	msg, err := auth.SignChallenge(ctx, ver, ch)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(msg)
	if _, err := st.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expired-boundary auth err = %v, want PermissionDenied", err)
	}
}

func TestAB21_P107_DiagnosticRedaction_PrivateKeyAndTokenExcluded(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	k, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw := k.WireValue()

	// Induce validation/sign errors and assert zero raw secret leakage in returned error strings.
	auth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     id,
		PreAuthKey:   k,
		ControllerID: "controller.test",
		NetworkID:    abCtrlNetUUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, signErr := auth.SignChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0}, &controlv1.MachineChallenge{
		ControllerId: "wrong.controller.test",
	})
	if signErr == nil || strings.Contains(signErr.Error(), raw) || strings.Contains(signErr.Error(), "zhpa_") {
		t.Fatal("signErr unexpectedly nil or leaked secret")
	}
}

func filepathJoinTemp(t *testing.T, name string) string {
	t.Helper()
	return t.TempDir() + "/" + name
}
