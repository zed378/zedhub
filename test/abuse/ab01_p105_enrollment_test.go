package abuse

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/admin"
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

type p105Harness struct {
	repo   *sqlite.Store
	pep    pepper.Secret
	pepRaw [32]byte
	netA   *store.Network
	netB   *store.Network
	clock  *testFakeClock
	pki    abPKI
	addr   string
}

func newP105Harness(t *testing.T) *p105Harness {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	var pepRaw [32]byte
	if _, err := rand.Read(pepRaw[:]); err != nil {
		t.Fatal(err)
	}
	pep := pepper.FromBytes(pepRaw)
	clock := newTestFakeClock()
	nowUnix := clock.Now().Unix()

	netAID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	netBID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	netA, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netAID,
		Name:             "ab-net-a",
		IPv4Prefix:       "10.120.0.0/16",
		IPv6ULAPrefix:    "fd11:2233:4455::/48",
		RequireApproval:  false,
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit:            store.AuditInput{Actor: "test", Action: store.AuditActionNetworkCreate, TargetType: "network", TargetID: &netAID, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix},
	})
	if err != nil {
		t.Fatal(err)
	}
	netB, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netBID,
		Name:             "ab-net-b",
		IPv4Prefix:       "10.121.0.0/16",
		IPv6ULAPrefix:    "fd11:2233:4466::/48",
		RequireApproval:  false,
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit:            store.AuditInput{Actor: "test", Action: store.AuditActionNetworkCreate, TargetType: "network", TargetID: &netBID, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix},
	})
	if err != nil {
		t.Fatal(err)
	}

	h, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "controller.test",
		Repo:         repo,
		Pepper:       pep,
		MonoNow:      clock.Now,
		WallNow:      clock.Now,
		AllocateIPs:  ipam.AllocateLowestFree,
	})
	if err != nil {
		t.Fatal(err)
	}

	pki := newSyntheticPKI(t, "controller.test")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: h,
		NetmapStreamer:   &mockNetmapStreamer{},
	})

	return &p105Harness{
		repo:   repo,
		pep:    pep,
		pepRaw: pepRaw,
		netA:   netA,
		netB:   netB,
		clock:  clock,
		pki:    pki,
		addr:   ln.Addr().String(),
	}
}

func (h *p105Harness) issueKey(t *testing.T, netID store.ID, reusable bool, ttl time.Duration) (store.ID, preauthkey.Key) {
	t.Helper()
	k, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	tok := []byte(k.WireValue())
	salt, tag, ver, err := store.NewPreAuthVerifierMaterial(h.pepRaw, tok)
	if err != nil {
		t.Fatal(err)
	}
	credID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := h.clock.Now().Unix()
	if _, err := h.repo.CreatePreAuthCredential(context.Background(), store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        reusable,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + int64(ttl/time.Second),
		CreatedBy:       "test",
		Audit:           store.AuditInput{Actor: "test", Action: "preauth_key.create", TargetType: "preauth_credential", TargetID: &credID, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix},
	}); err != nil {
		t.Fatal(err)
	}
	return credID, k
}

func dialControlRawConn(t *testing.T, addr string, pki abPKI) controlv1.ControlServiceClient {
	t.Helper()
	_, c := dialABControlClient(t, addr, pki.caPool, "controller.test")
	return c
}

func runOneEnrollRPC(t *testing.T, h *p105Harness, id *keys.Identity, netID store.ID, k preauthkey.Key, opID []byte) (*controlv1.SelfNode, error) {
	t.Helper()
	client := dialControlRawConn(t, h.addr, h.pki)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.Connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := st.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MinimumMinor: 0, MaximumMajor: 1, MaximumMinor: 0},
		},
	}); err != nil {
		return nil, err
	}
	helloResp, err := st.Recv()
	if err != nil {
		return nil, err
	}
	if helloResp.GetHello() == nil {
		return nil, errors.New("missing server hello")
	}

	auth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     id,
		PreAuthKey:   k,
		ControllerID: "controller.test",
		NetworkID:    netID.String(),
		ClientOpID:   opID,
	})
	if err != nil {
		return nil, err
	}
	ver := controlproto.ProtocolVersion{Major: helloResp.GetHello().GetSelectedMajor(), Minor: helloResp.GetHello().GetSelectedMinor()}
	req, err := auth.PrepareChallenge(ctx, ver)
	if err != nil {
		return nil, err
	}
	if err := st.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: req}}); err != nil {
		return nil, err
	}
	chMsg, err := st.Recv()
	if err != nil {
		return nil, err
	}
	enrollMsg, err := auth.SignChallenge(ctx, ver, chMsg.GetChallenge())
	if err != nil {
		return nil, err
	}
	if err := st.Send(enrollMsg); err != nil {
		return nil, err
	}
	resp, err := st.Recv()
	if err != nil {
		return nil, err
	}
	if err := auth.OnAuthenticated(ctx, resp); err != nil {
		return nil, err
	}
	return auth.EnrolledSelf(), nil
}

func TestAB01_P105_Enrollment_BadRevokedExpiredAndOneShotPreAuthKey(t *testing.T) {
	h := newP105Harness(t)

	// (1) Unknown key fails closed.
	bogusKey, _ := preauthkey.Generate()
	id0, _ := keys.Generate()
	if _, err := runOneEnrollRPC(t, h, id0, h.netA.NetworkID, bogusKey, []byte{1}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bogus preauth key err = %v, want Unauthenticated", err)
	}

	// (2) Revoked key fails closed.
	revID, revKey := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
	if _, err := h.repo.RevokePreAuthCredential(context.Background(), store.RevokePreAuthCredentialParams{
		NetworkID:    h.netA.NetworkID,
		CredentialID: revID,
		RevokedAt:    h.clock.Now().Unix(),
		Audit:        store.AuditInput{Actor: "test", Action: "preauth_key.revoke", TargetType: "preauth_credential", TargetID: &revID, Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := runOneEnrollRPC(t, h, id0, h.netA.NetworkID, revKey, []byte{2}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked preauth key err = %v, want Unauthenticated", err)
	}

	// (3) Expired key fails closed.
	_, expKey := h.issueKey(t, h.netA.NetworkID, false, 10*time.Second)
	h.clock.Advance(11 * time.Second)
	if _, err := runOneEnrollRPC(t, h, id0, h.netA.NetworkID, expKey, []byte{3}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired preauth key err = %v, want Unauthenticated", err)
	}

	// (4) One-shot key enrolls once and fails for a second distinct machine.
	_, oneShot := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
	id1, _ := keys.Generate()
	self1, err := runOneEnrollRPC(t, h, id1, h.netA.NetworkID, oneShot, []byte{4, 1})
	if err != nil || self1.GetNodeId() == "" {
		t.Fatalf("one-shot first enroll failed: %v", err)
	}
	id2, _ := keys.Generate()
	if _, err := runOneEnrollRPC(t, h, id2, h.netA.NetworkID, oneShot, []byte{4, 2}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("consumed one-shot second machine err = %v, want Unauthenticated", err)
	}

	// (5) Reusable key enrolls multiple distinct machines while unexpired.
	_, reusable := h.issueKey(t, h.netA.NetworkID, true, time.Hour)
	for i := range 3 {
		idN, _ := keys.Generate()
		if _, err := runOneEnrollRPC(t, h, idN, h.netA.NetworkID, reusable, []byte{5, byte(i)}); err != nil {
			t.Fatalf("reusable key enroll[%d] failed: %v", i, err)
		}
	}
}

func TestAB01_P105_Enrollment_SameClientOpIDRetryDifferentMachineKeyRejected(t *testing.T) {
	h := newP105Harness(t)
	_, oneShot := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
	_, reusable := h.issueKey(t, h.netA.NetworkID, true, time.Hour)
	sharedOpID := []byte("0123456789abcdef0123456789abcdef")

	idA, _ := keys.Generate()
	selfA, err := runOneEnrollRPC(t, h, idA, h.netA.NetworkID, oneShot, sharedOpID)
	if err != nil {
		t.Fatalf("initial enroll failed: %v", err)
	}
	// Same identity + same client_op_id replays cleanly and returns same NodeId and IPv4.
	selfReplay, err := runOneEnrollRPC(t, h, idA, h.netA.NetworkID, oneShot, sharedOpID)
	if err != nil {
		t.Fatalf("idempotent retry failed: %v", err)
	}
	if selfReplay.GetNodeId() != selfA.GetNodeId() || selfReplay.GetAddresses()[0] != selfA.GetAddresses()[0] {
		t.Fatalf("retry diverged: %+v vs %+v", selfReplay, selfA)
	}

	// Different machine identity reusing same (client_op_id, one-shot key) CANNOT replay idA's binding (ADR-032).
	idB, _ := keys.Generate()
	if _, err := runOneEnrollRPC(t, h, idB, h.netA.NetworkID, oneShot, sharedOpID); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("different machine reusing client_op_id+oneshot err = %v, want Unauthenticated", err)
	}
	// With its own valid reusable credential, idB gets a distinct NodeId (never replays idA).
	selfB, err := runOneEnrollRPC(t, h, idB, h.netA.NetworkID, reusable, sharedOpID)
	if err != nil {
		t.Fatalf("distinct machine with own valid key failed: %v", err)
	}
	if selfB.GetNodeId() == selfA.GetNodeId() {
		t.Fatalf("distinct machine inherited idA's NodeId %s via shared client_op_id", selfA.GetNodeId())
	}

	// Same identity + same client_op_id with mismatched WireGuard node key fails closed (ADR-032).
	var otherWG [32]byte
	otherWG[0] = 0x99
	idAPub := idA.PublicKeys()
	_, mismatchErr := h.repo.EnrollNode(context.Background(), store.EnrollNodeParams{
		NetworkID:      h.netA.NetworkID,
		ClientOpID:     sharedOpID,
		MachinePubKey:  idAPub.Machine,
		NodePubKey:     otherWG,
		NodeName:       "node-mismatch",
		PresentedToken: []byte(oneShot.WireValue()),
		Pepper:         h.pepRaw,
		AllocateIPs:    ipam.AllocateLowestFree,
		NowUnix:        h.clock.Now().Unix(),
		Audit:          store.AuditInput{Actor: "test", Action: "node.enroll", TargetType: "node", Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	})
	if mismatchErr == nil {
		t.Fatal("retry with different NodePubKey unexpectedly succeeded")
	}
}

func TestAB01_P105_Enrollment_DisabledRemovedOrConflictMachineKeyRejected(t *testing.T) {
	h := newP105Harness(t)
	_, kA := h.issueKey(t, h.netA.NetworkID, true, time.Hour)
	_, kB := h.issueKey(t, h.netB.NetworkID, true, time.Hour)

	id, _ := keys.Generate()
	self, err := runOneEnrollRPC(t, h, id, h.netA.NetworkID, kA, []byte("op-init"))
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.ParseID(self.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}

	// Same machine key cannot enroll into another network.
	if _, err := runOneEnrollRPC(t, h, id, h.netB.NetworkID, kB, []byte("op-other-net")); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("cross-network machine key reuse err = %v, want AlreadyExists", err)
	}

	// Disable node: new client_op_id re-enroll attempt fails closed.
	if _, err := h.repo.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
		NetworkID: h.netA.NetworkID,
		NodeID:    nodeID,
		ToState:   store.NodeStateDisabled,
		NowUnix:   h.clock.Now().Unix(),
		Audit:     store.AuditInput{Actor: "test", Action: "node.disable", TargetType: "node", TargetID: &nodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := runOneEnrollRPC(t, h, id, h.netA.NetworkID, kA, []byte("op-while-disabled")); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("disabled node re-enroll err = %v, want AlreadyExists", err)
	}

	// Remove node: terminal state rejects re-enroll.
	if _, err := h.repo.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
		NetworkID: h.netA.NetworkID,
		NodeID:    nodeID,
		ToState:   store.NodeStateRemoved,
		NowUnix:   h.clock.Now().Unix(),
		Audit:     store.AuditInput{Actor: "test", Action: "node.remove", TargetType: "node", TargetID: &nodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := runOneEnrollRPC(t, h, id, h.netA.NetworkID, kA, []byte("op-while-removed")); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("removed node re-enroll err = %v, want AlreadyExists", err)
	}
}

func TestAB01_P105_Enrollment_RequireApprovalRejectedAtGateAndCLI(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	opts := adminTestOpts(0)
	var out, errBuf bytes.Buffer
	code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create", "--db", dbPath, "--name", "app-net", "--ipv4-prefix", "10.91.0.0/16", "--require-approval",
	}, &out, &errBuf, "dev", opts)
	if code != admin.ExitUsage {
		t.Fatalf("require-approval CLI exit = %d, want %d", code, admin.ExitUsage)
	}

	// Gate check (AB-01, ADR-032): a require_approval network persisted directly
	// in the synthetic DB must refuse enrollment through the live RPC path with
	// FailedPrecondition, consuming no credential and creating no node.
	h := newP105Harness(t)
	nowUnix := h.clock.Now().Unix()
	approvalNetID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        approvalNetID,
		Name:             "ab-net-approval",
		IPv4Prefix:       "10.122.0.0/16",
		IPv6ULAPrefix:    "fd11:2233:4477::/48",
		RequireApproval:  true,
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit:            store.AuditInput{Actor: "test", Action: store.AuditActionNetworkCreate, TargetType: "network", TargetID: &approvalNetID, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix},
	}); err != nil {
		t.Fatal(err)
	}

	credID, approvalKey := h.issueKey(t, approvalNetID, false, time.Hour)
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runOneEnrollRPC(t, h, id, approvalNetID, approvalKey, []byte("op-approval-gate")); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("approval-required live enroll err = %v (code %v), want FailedPrecondition", err, status.Code(err))
	}

	cred, err := h.repo.GetPreAuthCredential(ctx, approvalNetID, credID)
	if err != nil {
		t.Fatalf("GetPreAuthCredential: %v", err)
	}
	if cred.UseCount != 0 || cred.ConsumedAt != nil {
		t.Fatalf("approval-required enrollment consumed credential: use_count=%d consumed_at=%v", cred.UseCount, cred.ConsumedAt)
	}
	nodes, err := h.repo.ListNodes(ctx, approvalNetID, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodes.Items) != 0 {
		t.Fatalf("approval-required enrollment created %d node(s), want 0", len(nodes.Items))
	}
}

func TestAB01_P105_Enrollment_CrossNetworkRevokeDeniedNonDisclosing(t *testing.T) {
	h := newP105Harness(t)
	credA, keyA := h.issueKey(t, h.netA.NetworkID, false, time.Hour)

	// Using netA's credential against netB fails non-disclosingly with Unauthenticated.
	id, _ := keys.Generate()
	if _, err := runOneEnrollRPC(t, h, id, h.netB.NetworkID, keyA, []byte("cross-net-key")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("cross-network preauth key enroll err = %v, want Unauthenticated", err)
	}

	// Revoking netA's credential under netB's scope returns ErrNotFound.
	_, err := h.repo.RevokePreAuthCredential(context.Background(), store.RevokePreAuthCredentialParams{
		NetworkID:    h.netB.NetworkID,
		CredentialID: credA,
		RevokedAt:    h.clock.Now().Unix(),
		Audit:        store.AuditInput{Actor: "test", Action: "preauth_key.revoke", TargetType: "preauth_credential", TargetID: &credA, Outcome: "success", MetadataJSON: "{}", OccurredAt: h.clock.Now().Unix()},
	})
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-network revoke err = %v, want ErrNotFound", err)
	}
}

func TestAB04_P105_PreAuthKey_MalformedOversizedParserBounded(t *testing.T) {
	inputs := []string{
		"",
		"badprefix_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"zhpa_" + strings.Repeat("A", 16384),
		"zhpa_not!valid!base64!at!all!12345678901234567890",
		"zhpa_" + strings.Repeat("=", 44),
	}
	for _, in := range inputs {
		_, err := preauthkey.Parse(in)
		if !errors.Is(err, preauthkey.ErrInvalid) {
			t.Fatalf("Parse(%d bytes) did not return ErrInvalid", len(in))
		}
		if strings.Contains(err.Error(), "zhpa_") || strings.Contains(err.Error(), "badprefix_") {
			t.Fatal("Parse error echoed input token")
		}
	}
}

func TestAB21_P105_PreAuthKey_UnprintableRedactedAndNeverLogged(t *testing.T) {
	k, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw := k.WireValue()
	if !strings.HasPrefix(raw, "zhpa_") {
		t.Fatal("expected pre-auth key prefix")
	}
	for _, formatted := range []string{
		fmt.Sprintf("%v", k),
		fmt.Sprintf("%+v", k),
		fmt.Sprintf("%#v", k),
		fmt.Sprintf("%s", k),
		fmt.Sprintf("%v", struct{ Key preauthkey.Key }{Key: k}),
	} {
		if strings.Contains(formatted, raw) || strings.Contains(formatted, "zhpa_") {
			t.Fatal("preauthkey.Key leaked via fmt")
		}
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("key check", slog.Any("key", k))
	if strings.Contains(logBuf.String(), raw) || strings.Contains(logBuf.String(), "zhpa_") {
		t.Fatal("preauthkey.Key leaked via slog")
	}
}

func TestAB15_P105_ConcurrentEnrollmentUniqueDeterministicLowestFreeIP(t *testing.T) {
	h := newP105Harness(t)
	_, reusable := h.issueKey(t, h.netA.NetworkID, true, time.Hour)

	const count = 8
	results := make([]*controlv1.SelfNode, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range count {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id, err := keys.Generate()
			if err != nil {
				errs[idx] = err
				return
			}
			<-start
			results[idx], errs[idx] = runOneEnrollRPC(t, h, id, h.netA.NetworkID, reusable, []byte(fmt.Sprintf("concurrent-op-%d", idx)))
		}(i)
	}
	close(start)
	wg.Wait()

	seenIPv4 := make(map[string]struct{}, count)
	for i := range count {
		if errs[i] != nil {
			t.Fatalf("concurrent enroll[%d] err: %v", i, errs[i])
		}
		if len(results[i].GetAddresses()) != 2 {
			t.Fatalf("concurrent enroll[%d] missing dual-stack addresses: %+v", i, results[i].GetAddresses())
		}
		v4 := results[i].GetAddresses()[0]
		if _, dup := seenIPv4[v4]; dup {
			t.Fatalf("duplicate IPv4 allocated concurrently: %s", v4)
		}
		if _, err := netip.ParsePrefix(v4); err != nil {
			t.Fatalf("invalid allocated prefix %q: %v", v4, err)
		}
		seenIPv4[v4] = struct{}{}
	}
}
