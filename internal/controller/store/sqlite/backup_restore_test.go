package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/zed378/zedhub/internal/controller/store"
)

type brFixture struct {
	dbPath     string
	instID     store.ID
	netID      store.ID
	activeNode store.ID
	disNode    store.ID
	expNode    store.ID
	remNode    store.ID
	credID     store.ID
	credToken  []byte
	pepper     [32]byte
	userID     store.ID
	sessHash   [32]byte
	tokenHash  [32]byte
	joinUser   store.ID
	joinUserHM [32]byte
	joinAppr   store.ID
	now        int64
}

func brAudit(action, targetType string, targetID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "host:test",
		Action:       action,
		TargetType:   targetType,
		TargetID:     targetID,
		Outcome:      "success",
		MetadataJSON: "{}",
		OccurredAt:   now,
	}
}

func brKey(seed byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = seed
	}
	return k
}

func brKeyBytes(seed byte) []byte {
	k := brKey(seed)
	return k[:]
}

func brSetupFixture(t *testing.T, ctx context.Context, dbPath string) (*Store, brFixture) {
	t.Helper()
	now := int64(1700000000)
	s, err := Open(ctx, Config{Path: dbPath})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	instID, _ := store.NewID()
	if _, err := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now,
		Audit:          brAudit(store.AuditActionSystemBootstrap, "installation", &instID, now),
	}); err != nil {
		t.Fatalf("BootstrapInstallation: %v", err)
	}

	netID, _ := store.NewID()
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "corp",
		IPv4Prefix:       "100.64.0.0/24",
		IPv6ULAPrefix:    "fd00:1::/64",
		RequireApproval:  false,
		NodeKeyLifetimeS: 86400 * 30,
		NowUnix:          now,
		Audit:            brAudit(store.AuditActionNetworkCreate, "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := brKey(0x42)
	credID, _ := store.NewID()
	credToken := []byte("secret-preauth-token-for-restore-test")
	var salt [32]byte
	salt[0] = 7
	lookupTag := store.ComputeLookupTag(pepper, credToken)
	verifier := store.ComputeSaltedVerifier(salt, credToken)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       lookupTag,
		Verifier:        verifier,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 86400,
		CreatedBy:       "host:test",
		Audit:           brAudit(store.AuditActionPreAuthCreate, "preauth_credential", &credID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	enroll := func(seed byte, name string, ip4 byte) store.ID {
		opID := []byte("op-" + name)
		var static4 [4]byte
		static4 = [4]byte{100, 64, 0, ip4}
		var static6 [16]byte
		static6[0], static6[1], static6[3], static6[15] = 0xfd, 0x00, 0x01, ip4
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netID,
			ClientOpID:     opID,
			MachinePubKey:  brKey(seed),
			NodePubKey:     brKey(seed + 0x10),
			NodeName:       name,
			PresentedToken: credToken,
			Pepper:         pepper,
			StaticIPv4:     &static4,
			StaticIPv6:     &static6,
			NowUnix:        now,
			Audit:          brAudit(store.AuditActionNodeEnroll, "node", nil, now),
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}

	activeNode := enroll(1, "active-node", 1)
	disNode := enroll(2, "disabled-node", 2)
	expNode := enroll(3, "expired-node", 3)
	remNode := enroll(4, "removed-node", 4)

	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: disNode, ToState: store.NodeStateDisabled, NowUnix: now,
		Audit: brAudit(store.AuditActionNodeDisable, "node", &disNode, now),
	}); err != nil {
		t.Fatalf("disable node: %v", err)
	}
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: expNode, ToState: store.NodeStateExpired, NowUnix: now,
		Audit: brAudit(store.AuditActionNodeExpire, "node", &expNode, now),
	}); err != nil {
		t.Fatalf("expire node: %v", err)
	}
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: remNode, ToState: store.NodeStateRemoved, NowUnix: now,
		Audit: brAudit(store.AuditActionNodeRemove, "node", &remNode, now),
	}); err != nil {
		t.Fatalf("remove node: %v", err)
	}

	// Owner account (without TOTP so session auth works with AuthLevelPassword only if non-owner).
	// Create a member account for password-level session and API token authentication tests.
	userID, _ := store.NewID()
	netCopy := netID
	if _, err := s.CreateUser(ctx, store.CreateUserParams{
		UserID:       userID,
		Username:     "member1",
		DisplayName:  "Member One",
		PasswordHash: "fake-argon2id-hash",
		Grants:       []store.RoleGrant{{Role: store.RoleMember, NetworkID: &netCopy}},
		NowUnix:      now,
		Audit:        brAudit(store.AuditActionUserCreate, "user", &userID, now),
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	sessID, _ := store.NewID()
	sessHash := sha256.Sum256([]byte("session-token-1"))
	if _, err := s.CreateSession(ctx, store.CreateSessionParams{
		UserID: userID,
		Session: store.NewSession{
			SessionID:    sessID,
			TokenHash:    sessHash,
			PasswordHash: "fake-argon2id-hash",
			Audit:        brAudit(store.AuditActionSessionCreate, "session", &sessID, now),
		},
		NowUnix: now,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	tokID, _ := store.NewID()
	tokHash := sha256.Sum256([]byte("api-token-1"))
	if _, err := s.CreateAPIToken(ctx, store.CreateAPITokenParams{
		TokenID:      tokID,
		UserID:       userID,
		TokenHash:    tokHash,
		Name:         "ci-reader",
		Scopes:       []string{store.PermNodeRead.Scope()},
		NetworkID:    &netCopy,
		ExpiresAt:    now + 86400,
		PasswordHash: "fake-argon2id-hash",
		NowUnix:      now,
		Audit:        brAudit(store.AuditActionTokenCreate, "api_token", &tokID, now),
	}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	if _, err := s.RecordLoginFailure(ctx, userID, now); err != nil {
		t.Fatalf("RecordLoginFailure: %v", err)
	}

	// Open join requests: one awaiting_user, one awaiting_approval.
	joinUser, _ := store.NewID()
	codeHM := brKey(0x99)
	if _, err := s.CreateJoinRequest(ctx, store.CreateJoinRequestParams{
		RequestID:     joinUser,
		NetworkID:     netID,
		MachinePubKey: brKey(0x51),
		NodePubKey:    brKey(0x61),
		ClientOpID:    []byte("join-op-1"),
		SuggestedName: "pending-user",
		CodeHMAC:      &codeHM,
		NowUnix:       now,
		Audit:         brAudit(store.AuditActionJoinCreate, "join_request", &joinUser, now),
	}); err != nil {
		t.Fatalf("CreateJoinRequest(user): %v", err)
	}

	joinAppr, _ := store.NewID()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO join_requests (
			request_id, network_id, purpose, node_id, machine_pubkey, node_pubkey, disco_pubkey,
			client_op_id, suggested_name, state, outcome, code_hmac, credential_id, confirmed_by_user_id,
			created_at, updated_at, expires_at, closed_at
		) VALUES (?, ?, 'enroll', NULL, ?, ?, NULL, ?, 'pending-appr', 'awaiting_approval', NULL, NULL, NULL, ?, ?, ?, ?, NULL)`,
		joinAppr[:], netID[:], brKeyBytes(0x52), brKeyBytes(0x62), []byte("join-op-2"), userID[:], now, now, now+3600,
	); err != nil {
		t.Fatalf("insert awaiting_approval join request: %v", err)
	}

	// Seed a management_replays row.
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO management_replays (user_id, route_digest, key_digest, body_digest, target_id, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		userID[:], brKeyBytes(0x71), brKeyBytes(0x72), brKeyBytes(0x73), netID[:], now+3600,
	); err != nil {
		t.Fatalf("insert management_replays: %v", err)
	}

	return s, brFixture{
		dbPath:     dbPath,
		instID:     instID,
		netID:      netID,
		activeNode: activeNode,
		disNode:    disNode,
		expNode:    expNode,
		remNode:    remNode,
		credID:     credID,
		credToken:  credToken,
		pepper:     pepper,
		userID:     userID,
		sessHash:   sessHash,
		tokenHash:  tokHash,
		joinUser:   joinUser,
		joinUserHM: codeHM,
		joinAppr:   joinAppr,
		now:        now,
	}
}

func TestOnlineBackupWALConsistency(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")
	snapPath := filepath.Join(dir, "snap.db")

	s, fx := brSetupFixture(t, ctx, dbPath)
	defer func() { _ = s.Close() }()

	// Run concurrent writes while taking the online backup.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_, err := s.RenameNode(ctx, store.RenameNodeParams{
				NetworkID: fx.netID,
				NodeID:    fx.activeNode,
				Name:      "active-node",
				NowUnix:   fx.now + int64(i),
				Audit:     brAudit(store.AuditActionNodeRename, "node", &fx.activeNode, fx.now+int64(i)),
			})
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
		}
	}()

	if err := s.SnapshotTo(ctx, snapPath); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("SnapshotTo: %v", err)
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatalf("concurrent writer failed: %v", err)
	default:
	}

	// Snapshot must be one file without WAL/SHM sidecars.
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(snapPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("snapshot sidecar %s should not exist, err=%v", suffix, err)
		}
	}

	beforeInfo, err := os.Stat(snapPath)
	if err != nil {
		t.Fatalf("stat snap: %v", err)
	}
	summary, err := CheckCandidate(ctx, snapPath)
	if err != nil {
		t.Fatalf("CheckCandidate: %v", err)
	}
	afterInfo, err := os.Stat(snapPath)
	if err != nil {
		t.Fatalf("stat snap after check: %v", err)
	}
	if !afterInfo.ModTime().Equal(beforeInfo.ModTime()) || afterInfo.Size() != beforeInfo.Size() {
		t.Fatalf("CheckCandidate modified candidate file")
	}
	if summary.InstallationID != fx.instID {
		t.Fatalf("InstallationID mismatch: got %s want %s", summary.InstallationID, fx.instID)
	}
	if summary.Networks != 1 || summary.Users != 1 {
		t.Fatalf("unexpected counts: %+v", summary)
	}
	if summary.Nodes.Active != 1 || summary.Nodes.Disabled != 1 || summary.Nodes.Expired != 1 || summary.Nodes.Removed != 1 {
		t.Fatalf("unexpected node counts: %+v", summary.Nodes)
	}
	if summary.NewestAuditAt == nil || *summary.NewestAuditAt < fx.now {
		t.Fatalf("unexpected NewestAuditAt: %v", summary.NewestAuditAt)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(snapPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("CheckCandidate created sidecar %s", suffix)
		}
	}
}

func TestBackupFailureAndCancellation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")

	s, _ := brSetupFixture(t, ctx, dbPath)
	defer func() { _ = s.Close() }()

	// Pre-existing destination must fail without overwriting or deleting it.
	existing := filepath.Join(dir, "existing.db")
	if err := os.WriteFile(existing, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write existing: %v", err)
	}
	if err := s.SnapshotTo(ctx, existing); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("SnapshotTo existing: got %v, want ErrConflict", err)
	}
	data, err := os.ReadFile(existing)
	if err != nil || string(data) != "keep-me" {
		t.Fatalf("existing file was altered: err=%v data=%q", err, string(data))
	}

	// Cancelled context leaves no file behind.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	cancelledDst := filepath.Join(dir, "cancelled.db")
	if err := s.SnapshotTo(cancelCtx, cancelledDst); !errors.Is(err, context.Canceled) {
		t.Fatalf("SnapshotTo cancelled: got %v, want context.Canceled", err)
	}
	if _, err := os.Stat(cancelledDst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled snapshot file should not exist, err=%v", err)
	}

	// Missing parent directory fails cleanly and leaves no file.
	missingDirDst := filepath.Join(dir, "no-such-dir", "snap.db")
	if err := s.SnapshotTo(ctx, missingDirDst); err == nil {
		t.Fatalf("SnapshotTo missing dir unexpectedly succeeded")
	}
}

func TestPrepareRestoreMutationsAndSecondRun(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	livePath := filepath.Join(dir, "live.db")
	candPath := filepath.Join(dir, "candidate.db")

	s, fx := brSetupFixture(t, ctx, livePath)
	if err := s.SnapshotTo(ctx, candPath); err != nil {
		_ = s.Close()
		t.Fatalf("SnapshotTo: %v", err)
	}
	_ = s.Close()

	restoreAt := fx.now + 500
	sum, err := PrepareRestore(ctx, candPath, restoreAt)
	if err != nil {
		t.Fatalf("PrepareRestore: %v", err)
	}
	if sum.HistoryEpochAfter != sum.HistoryEpochBefore+RestoreEpochAdvance {
		t.Fatalf("epoch advance mismatch: before=%d after=%d", sum.HistoryEpochBefore, sum.HistoryEpochAfter)
	}
	if sum.RelayMapRevisionAfter != sum.RelayMapRevisionBefore+RestoreRevisionAdvance {
		t.Fatalf("relay map rev mismatch: before=%d after=%d", sum.RelayMapRevisionBefore, sum.RelayMapRevisionAfter)
	}
	if sum.RelayFeedRevisionAfter != sum.RelayFeedRevisionBefore+RestoreRevisionAdvance {
		t.Fatalf("relay feed rev mismatch: before=%d after=%d", sum.RelayFeedRevisionBefore, sum.RelayFeedRevisionAfter)
	}
	if sum.Networks != 1 || sum.DisabledNodes != 1 || sum.RevokedPreAuthKeys != 1 ||
		sum.VoidedJoinRequests != 2 || sum.RevokedSessions != 1 || sum.RevokedAPITokens != 1 ||
		sum.DeletedReplays != 1 || sum.DeletedLoginThrottles != 1 || sum.DeletedOutboxRows == 0 {
		t.Fatalf("unexpected restore summary: %+v", sum)
	}

	// Must be a single file without WAL/SHM sidecars.
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(candPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("restored candidate has sidecar %s", suffix)
		}
	}

	// Verify every effect through public repository methods.
	rs, err := OpenExisting(ctx, Config{Path: candPath})
	if err != nil {
		t.Fatalf("OpenExisting restored: %v", err)
	}
	defer func() { _ = rs.Close() }()

	// Active node is now disabled.
	node, err := rs.GetNode(ctx, fx.netID, fx.activeNode)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.Node.State != store.NodeStateDisabled {
		t.Fatalf("active node state after restore: got %s, want disabled", node.Node.State)
	}

	// Policy revision raised by 2^32.
	net, err := rs.GetNetwork(ctx, fx.netID)
	if err != nil {
		t.Fatalf("GetNetwork: %v", err)
	}
	if net.PolicyRevision < uint64(RestoreRevisionAdvance) {
		t.Fatalf("policy revision not raised: %d", net.PolicyRevision)
	}

	// Pre-auth key is refused by EnrollNode.
	var s4 [4]byte
	s4 = [4]byte{100, 64, 0, 99}
	var s6 [16]byte
	s6[0], s6[3], s6[15] = 0xfd, 1, 99
	if _, err := rs.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      fx.netID,
		ClientOpID:     []byte("post-restore-op"),
		MachinePubKey:  brKey(0xa1),
		NodePubKey:     brKey(0xa2),
		NodeName:       "after-restore",
		PresentedToken: fx.credToken,
		Pepper:         fx.pepper,
		StaticIPv4:     &s4,
		StaticIPv6:     &s6,
		NowUnix:        restoreAt,
		Audit:          brAudit(store.AuditActionNodeEnroll, "node", nil, restoreAt),
	}); !errors.Is(err, store.ErrCredentialRevoked) {
		t.Fatalf("EnrollNode with pre-restore key: got %v, want ErrCredentialRevoked", err)
	}

	// Session and API token are refused.
	if _, _, err := rs.AuthenticateSession(ctx, fx.sessHash, restoreAt); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("AuthenticateSession after restore: got %v, want ErrNotFound", err)
	}
	if _, _, err := rs.AuthenticateAPIToken(ctx, fx.tokenHash, restoreAt); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("AuthenticateAPIToken after restore: got %v, want ErrNotFound", err)
	}

	// Join requests are voided and refused through public methods.
	if _, err := rs.FindJoinRequestByCode(ctx, fx.joinUserHM, fx.userID, restoreAt); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindJoinRequestByCode after restore: got %v, want ErrNotFound", err)
	}
	if _, err := rs.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: fx.netID,
		RequestID: fx.joinAppr,
		NowUnix:   restoreAt,
		Audit:     brAudit(store.AuditActionJoinApprove, "join_request", &fx.joinAppr, restoreAt),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("ApproveJoinRequest after restore: got %v, want ErrInvalidTransition", err)
	}

	// Login throttle is cleared.
	lr, err := rs.GetLoginRecordByID(ctx, fx.userID)
	if err != nil {
		t.Fatalf("GetLoginRecordByID: %v", err)
	}
	if lr.Throttle.FailedAttempts != 0 {
		t.Fatalf("login throttle not cleared: %+v", lr.Throttle)
	}

	// Relay cutoff is set to restore time.
	relayState, err := rs.ReadRelayState(ctx, restoreAt)
	if err != nil {
		t.Fatalf("ReadRelayState: %v", err)
	}
	if relayState.RevokedBeforeUnixS == nil || *relayState.RevokedBeforeUnixS != restoreAt {
		t.Fatalf("unexpected relay cutoff: %v", relayState.RevokedBeforeUnixS)
	}

	// Audit events exist: one system.restore and one network.restore.
	sysEvents, err := rs.QueryAuditEvents(ctx, store.AuditQuery{Global: true, Action: store.AuditActionSystemRestore})
	if err != nil || len(sysEvents.Items) != 1 {
		t.Fatalf("expected 1 system.restore event, got len=%d err=%v", len(sysEvents.Items), err)
	}
	netEvents, err := rs.QueryAuditEvents(ctx, store.AuditQuery{NetworkID: &fx.netID, Action: store.AuditActionNetworkRestore})
	if err != nil || len(netEvents.Items) != 1 {
		t.Fatalf("expected 1 network.restore event, got len=%d err=%v", len(netEvents.Items), err)
	}

	if err := rs.Close(); err != nil {
		t.Fatalf("rs.Close: %v", err)
	}

	// Second PrepareRestore of the same candidate succeeds and advances again.
	sum2, err := PrepareRestore(ctx, candPath, restoreAt+10)
	if err != nil {
		t.Fatalf("second PrepareRestore: %v", err)
	}
	if sum2.HistoryEpochAfter != sum.HistoryEpochAfter+RestoreEpochAdvance {
		t.Fatalf("second epoch mismatch: %d -> %d", sum.HistoryEpochAfter, sum2.HistoryEpochAfter)
	}
	if sum2.DisabledNodes != 0 || sum2.RevokedPreAuthKeys != 0 || sum2.VoidedJoinRequests != 0 ||
		sum2.RevokedSessions != 0 || sum2.RevokedAPITokens != 0 {
		t.Fatalf("second restore should find nothing newly active/open: %+v", sum2)
	}
}

func TestRestoreOverflowBounds(t *testing.T) {
	ctx := context.Background()

	t.Run("epoch_max_accepted_and_overflow", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "epoch.db")
		s, fx := brSetupFixture(t, ctx, dbPath)
		maxAccepted := int64(math.MaxUint32) - RestoreEpochAdvance - 1
		if _, err := s.db.ExecContext(ctx, `UPDATE history_epoch SET value = ? WHERE singleton_key = 1`, maxAccepted); err != nil {
			t.Fatalf("set epoch: %v", err)
		}
		if _, err := s.prepareRestore(ctx, fx.now+10); err != nil {
			t.Fatalf("expected maxAccepted epoch to succeed: %v", err)
		}
		// NextHistoryEpoch must still succeed once at serve start, reaching MaxUint32.
		ep, err := s.NextHistoryEpoch(ctx)
		if err != nil || ep != math.MaxUint32 {
			t.Fatalf("NextHistoryEpoch after maxAccepted restore: got %d err=%v", ep, err)
		}
		// Reset to one higher: must refuse.
		if _, err := s.db.ExecContext(ctx, `UPDATE history_epoch SET value = ? WHERE singleton_key = 1`, maxAccepted+1); err != nil {
			t.Fatalf("set overflow epoch: %v", err)
		}
		if _, err := s.prepareRestore(ctx, fx.now+20); !errors.Is(err, store.ErrHistoryEpochExhausted) {
			t.Fatalf("overflow epoch: got %v, want ErrHistoryEpochExhausted", err)
		}
		_ = s.Close()
	})

	t.Run("policy_revision_overflow", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "polrev.db")
		s, fx := brSetupFixture(t, ctx, dbPath)
		tooHigh := math.MaxInt64 - RestoreRevisionAdvance + 1
		if _, err := s.db.ExecContext(ctx, `UPDATE networks SET policy_revision = ? WHERE network_id = ?`, tooHigh, fx.netID[:]); err != nil {
			t.Fatalf("set policy_revision: %v", err)
		}
		if _, err := s.prepareRestore(ctx, fx.now+10); !errors.Is(err, store.ErrRevisionExhausted) {
			t.Fatalf("overflow policy_revision: got %v, want ErrRevisionExhausted", err)
		}
		_ = s.Close()
	})

	t.Run("relay_map_revision_overflow", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "rmap.db")
		s, fx := brSetupFixture(t, ctx, dbPath)
		tooHigh := math.MaxInt64 - RestoreRevisionAdvance + 1
		if _, err := s.db.ExecContext(ctx, `UPDATE relay_map_state SET revision = ? WHERE singleton_key = 1`, tooHigh); err != nil {
			t.Fatalf("set relay revision: %v", err)
		}
		if _, err := s.prepareRestore(ctx, fx.now+10); !errors.Is(err, store.ErrRevisionExhausted) {
			t.Fatalf("overflow relay revision: got %v, want ErrRevisionExhausted", err)
		}
		_ = s.Close()
	})

	t.Run("relay_feed_revision_overflow", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "rfeed.db")
		s, fx := brSetupFixture(t, ctx, dbPath)
		tooHigh := math.MaxInt64 - RestoreRevisionAdvance + 1
		if _, err := s.db.ExecContext(ctx, `UPDATE relay_map_state SET feed_revision = ? WHERE singleton_key = 1`, tooHigh); err != nil {
			t.Fatalf("set relay feed_revision: %v", err)
		}
		if _, err := s.prepareRestore(ctx, fx.now+10); !errors.Is(err, store.ErrRevisionExhausted) {
			t.Fatalf("overflow relay feed_revision: got %v, want ErrRevisionExhausted", err)
		}
		_ = s.Close()
	})
}

func TestRestoreAuditAtomicity(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "atomic.db")
	s, fx := brSetupFixture(t, ctx, dbPath)
	defer func() { _ = s.Close() }()

	var epochBefore int64
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM history_epoch WHERE singleton_key = 1`).Scan(&epochBefore); err != nil {
		t.Fatalf("read epoch: %v", err)
	}
	netBefore, err := s.GetNetwork(ctx, fx.netID)
	if err != nil {
		t.Fatalf("GetNetwork: %v", err)
	}

	s.faultMu.Lock()
	s.faultStep = "audit_insert"
	s.faultMu.Unlock()

	if _, err := s.prepareRestore(ctx, fx.now+100); err == nil {
		t.Fatalf("expected injected audit_insert failure")
	}

	s.faultMu.Lock()
	s.faultStep = ""
	s.faultMu.Unlock()

	var epochAfter int64
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM history_epoch WHERE singleton_key = 1`).Scan(&epochAfter); err != nil {
		t.Fatalf("read epoch after rollback: %v", err)
	}
	if epochAfter != epochBefore {
		t.Fatalf("epoch changed despite rollback: %d -> %d", epochBefore, epochAfter)
	}
	netAfter, err := s.GetNetwork(ctx, fx.netID)
	if err != nil {
		t.Fatalf("GetNetwork after rollback: %v", err)
	}
	if netAfter.PolicyRevision != netBefore.PolicyRevision {
		t.Fatalf("policy_revision changed despite rollback: %d -> %d", netBefore.PolicyRevision, netAfter.PolicyRevision)
	}
	nodeAfter, err := s.GetNode(ctx, fx.netID, fx.activeNode)
	if err != nil {
		t.Fatalf("GetNode after rollback: %v", err)
	}
	if nodeAfter.Node.State != store.NodeStateActive {
		t.Fatalf("active node changed despite rollback: %s", nodeAfter.Node.State)
	}
	if _, _, err := s.AuthenticateSession(ctx, fx.sessHash, fx.now+100); err != nil {
		t.Fatalf("session should remain valid after rollback: %v", err)
	}
	if _, _, err := s.AuthenticateAPIToken(ctx, fx.tokenHash, fx.now+100); err != nil {
		t.Fatalf("token should remain valid after rollback: %v", err)
	}
}

func TestRestoreSchemaCompatibility(t *testing.T) {
	ctx := context.Background()

	t.Run("schema_18_migrates_and_restores", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s18.db")

		migrationsFS, err := fs.Sub(embeddedMigrationsFS, "migrations")
		if err != nil {
			t.Fatalf("fs.Sub: %v", err)
		}
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		provider, err := goose.NewProvider(goose.DialectSQLite3, db, migrationsFS, goose.WithDisableGlobalRegistry(true))
		if err != nil {
			_ = db.Close()
			t.Fatalf("NewProvider: %v", err)
		}
		if _, err := provider.UpTo(ctx, 18); err != nil {
			_ = db.Close()
			t.Fatalf("UpTo(18): %v", err)
		}
		instID, _ := store.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO installation (installation_id, bootstrapped_at) VALUES (?, ?)`, instID.String(), 1700000000); err != nil {
			_ = db.Close()
			t.Fatalf("insert installation: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("db.Close: %v", err)
		}

		sum, err := CheckCandidate(ctx, dbPath)
		if err != nil {
			t.Fatalf("CheckCandidate(18): %v", err)
		}
		if sum.SchemaVersion != 18 || sum.InstallationID != instID {
			t.Fatalf("unexpected s18 summary: %+v", sum)
		}

		if _, err := PrepareRestore(ctx, dbPath, 1700000100); err != nil {
			t.Fatalf("PrepareRestore(18): %v", err)
		}
		rs, err := OpenExisting(ctx, Config{Path: dbPath})
		if err != nil {
			t.Fatalf("OpenExisting after s18 restore: %v", err)
		}
		ver, err := rs.SchemaVersion(ctx)
		_ = rs.Close()
		if err != nil || ver != 19 {
			t.Fatalf("expected schema 19 after restore, got %d err=%v", ver, err)
		}
	})

	t.Run("schema_20_refused", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s20.db")
		s, _ := brSetupFixture(t, ctx, dbPath)
		if _, err := s.db.ExecContext(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES (20, 1)`); err != nil {
			t.Fatalf("insert schema 20: %v", err)
		}
		_ = s.Close()
		if err := flattenCandidateToSingleFile(ctx, dbPath); err != nil {
			t.Fatalf("flatten: %v", err)
		}

		if _, err := CheckCandidate(ctx, dbPath); !errors.Is(err, store.ErrSchemaTooNew) {
			t.Fatalf("CheckCandidate(20): got %v, want ErrSchemaTooNew", err)
		}
		if _, err := PrepareRestore(ctx, dbPath, 1700000100); !errors.Is(err, store.ErrSchemaTooNew) {
			t.Fatalf("PrepareRestore(20): got %v, want ErrSchemaTooNew", err)
		}
	})

	t.Run("dirty_schema_refused", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "dirty.db")
		s, _ := brSetupFixture(t, ctx, dbPath)
		if _, err := s.db.ExecContext(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES (20, 0)`); err != nil {
			t.Fatalf("insert dirty row: %v", err)
		}
		_ = s.Close()
		if err := flattenCandidateToSingleFile(ctx, dbPath); err != nil {
			t.Fatalf("flatten: %v", err)
		}

		if _, err := CheckCandidate(ctx, dbPath); !errors.Is(err, store.ErrDirtyMigration) {
			t.Fatalf("CheckCandidate(dirty): got %v, want ErrDirtyMigration", err)
		}
		if _, err := PrepareRestore(ctx, dbPath, 1700000100); !errors.Is(err, store.ErrDirtyMigration) {
			t.Fatalf("PrepareRestore(dirty): got %v, want ErrDirtyMigration", err)
		}
	})
}
