package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
)

const joinRequestColumns = `request_id, network_id, purpose, node_id, machine_pubkey, node_pubkey, disco_pubkey,
	client_op_id, suggested_name, state, outcome, credential_id, confirmed_by_user_id,
	created_at, updated_at, expires_at, closed_at`

func scanJoinRequest(r rowScanner) (*store.JoinRequest, error) {
	var (
		reqIDB, netIDB, nodeIDB, machineB, nodePubB, discoB, clientOpID, credIDB, confirmedByB []byte
		purposeStr, stateStr                                                                   string
		outcome                                                                                sql.NullString
		closedAt                                                                               sql.NullInt64
		jr                                                                                     store.JoinRequest
	)
	if err := r.Scan(
		&reqIDB, &netIDB, &purposeStr, &nodeIDB, &machineB, &nodePubB, &discoB,
		&clientOpID, &jr.SuggestedName, &stateStr, &outcome, &credIDB, &confirmedByB,
		&jr.CreatedAt, &jr.UpdatedAt, &jr.ExpiresAt, &closedAt,
	); err != nil {
		return nil, err
	}
	var err error
	if jr.RequestID, err = bytesToID(reqIDB); err != nil {
		return nil, err
	}
	if jr.NetworkID, err = bytesToID(netIDB); err != nil {
		return nil, err
	}
	jr.Purpose = store.JoinPurpose(purposeStr)
	if !jr.Purpose.IsValid() {
		return nil, store.ErrStorage
	}
	if len(nodeIDB) > 0 {
		id, err := bytesToID(nodeIDB)
		if err != nil {
			return nil, err
		}
		jr.NodeID = &id
	}
	if jr.MachinePubKey, err = bytesTo32(machineB); err != nil {
		return nil, err
	}
	if jr.NodePubKey, err = bytesTo32(nodePubB); err != nil {
		return nil, err
	}
	if len(discoB) > 0 {
		d, err := bytesTo32(discoB)
		if err != nil {
			return nil, err
		}
		jr.DiscoPubKey = &d
	}
	jr.ClientOpID = bytes.Clone(clientOpID)
	jr.State = store.JoinState(stateStr)
	if !jr.State.IsValid() {
		return nil, store.ErrStorage
	}
	if outcome.Valid {
		o := store.JoinOutcome(outcome.String)
		if !o.IsValid() {
			return nil, store.ErrStorage
		}
		jr.Outcome = &o
	}
	if len(credIDB) > 0 {
		id, err := bytesToID(credIDB)
		if err != nil {
			return nil, err
		}
		jr.CredentialID = &id
	}
	if len(confirmedByB) > 0 {
		id, err := bytesToID(confirmedByB)
		if err != nil {
			return nil, err
		}
		jr.ConfirmedByUserID = &id
	}
	jr.ClosedAt = nullableInt(closedAt)
	return &jr, nil
}

func optionalIDBytes(id *store.ID) any {
	if id == nil {
		return nil
	}
	return id[:]
}

func optionalBytes32(b *[32]byte) any {
	if b == nil {
		return nil
	}
	return b[:]
}

func getJoinByIDTx(ctx context.Context, tx *sql.Tx, networkID, requestID store.ID) (*store.JoinRequest, error) {
	return scanJoinRequest(tx.QueryRowContext(ctx,
		`SELECT `+joinRequestColumns+` FROM join_requests WHERE network_id = ? AND request_id = ?`,
		networkID[:], requestID[:]))
}

func getOpenJoinByMachineTx(ctx context.Context, tx *sql.Tx, machinePubKey [32]byte) (*store.JoinRequest, error) {
	jr, err := scanJoinRequest(tx.QueryRowContext(ctx,
		`SELECT `+joinRequestColumns+` FROM join_requests WHERE machine_pubkey = ? AND state <> 'closed'`,
		machinePubKey[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return jr, err
}

func getJoinByCodeTx(ctx context.Context, tx *sql.Tx, codeHMAC [32]byte) (*store.JoinRequest, error) {
	return scanJoinRequest(tx.QueryRowContext(ctx,
		`SELECT `+joinRequestColumns+` FROM join_requests WHERE code_hmac = ? AND state = 'awaiting_user'`,
		codeHMAC[:]))
}

func determineJoinPurposeTx(ctx context.Context, tx *sql.Tx, networkID store.ID, machinePubKey [32]byte) (store.JoinPurpose, *store.ID, error) {
	var netB, idB []byte
	var stateStr string
	err := tx.QueryRowContext(ctx,
		`SELECT network_id, node_id, state FROM nodes WHERE machine_pubkey = ?`,
		machinePubKey[:]).Scan(&netB, &idB, &stateStr)
	if errors.Is(err, sql.ErrNoRows) {
		return store.JoinPurposeEnroll, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	nodeNet, err := bytesToID(netB)
	if err != nil {
		return "", nil, err
	}
	nodeID, err := bytesToID(idB)
	if err != nil {
		return "", nil, err
	}
	if nodeNet != networkID {
		return "", nil, store.ErrMachineKeyUsed
	}
	switch store.NodeState(stateStr) {
	case store.NodeStateActive, store.NodeStateExpired:
		return store.JoinPurposeReauth, &nodeID, nil
	default:
		// Disabled and removed nodes share the same error as another network (ADR-206).
		return "", nil, store.ErrMachineKeyUsed
	}
}

func requireUnusedJoinKeysTx(ctx context.Context, tx *sql.Tx, networkID, requestID store.ID, nodeID *store.ID, nodePubKey [32]byte, discoPubKey *[32]byte) error {
	var used bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM node_public_keys WHERE node_pubkey = ?)
		     OR EXISTS(SELECT 1 FROM join_requests WHERE node_pubkey = ? AND state <> 'closed' AND request_id <> ?)`,
		nodePubKey[:], nodePubKey[:], requestID[:]).Scan(&used); err != nil {
		return err
	}
	if used {
		return store.ErrConflict
	}
	if discoPubKey != nil {
		var selfNode store.ID
		if nodeID != nil {
			selfNode = *nodeID
		}
		if err := requireUnusedDiscoKey(ctx, tx, networkID, selfNode, *discoPubKey); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM join_requests WHERE network_id = ? AND disco_pubkey = ? AND state <> 'closed' AND request_id <> ?)`,
			networkID[:], discoPubKey[:], requestID[:]).Scan(&used); err != nil {
			return err
		}
		if used {
			return store.ErrConflict
		}
	}
	return nil
}

func checkAwaitingUserLimitsTx(ctx context.Context, tx *sql.Tx, networkID store.ID) error {
	var inNet, total int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM join_requests WHERE network_id = ? AND state = 'awaiting_user'`,
		networkID[:]).Scan(&inNet); err != nil {
		return err
	}
	if inNet >= store.MaxAwaitingUserPerNetwork {
		return store.ErrJoinRequestLimit
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM join_requests WHERE state = 'awaiting_user'`).Scan(&total); err != nil {
		return err
	}
	if total >= store.MaxAwaitingUserTotal {
		return store.ErrJoinRequestLimit
	}
	return nil
}

func checkAwaitingApprovalLimitTx(ctx context.Context, tx *sql.Tx, networkID store.ID) error {
	var inNet int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM join_requests WHERE network_id = ? AND state = 'awaiting_approval'`,
		networkID[:]).Scan(&inNet); err != nil {
		return err
	}
	if inNet >= store.MaxAwaitingApprovalPerNetwork {
		return store.ErrJoinRequestLimit
	}
	return nil
}

func checkAddOverflow(nowUnix, delta int64) error {
	if nowUnix > math.MaxInt64-delta {
		return fmt.Errorf("%w: timestamp exceeds range", store.ErrInvalidInput)
	}
	return nil
}

func joinBaseName(jr *store.JoinRequest) string {
	if jr.SuggestedName != "" {
		return jr.SuggestedName
	}
	return fmt.Sprintf("node-%x", jr.MachinePubKey[:6])
}

func auditWithTarget(in store.AuditInput, targetID store.ID) store.AuditInput {
	if in.TargetID == nil {
		in.TargetID = &targetID
	}
	return in
}

// loadConfirmerTx reports whether an account may confirm devices in a network.
// An auditor role alone is read-only and does not count (ADR-215).
func loadConfirmerTx(ctx context.Context, tx *sql.Tx, userID, networkID store.ID) (mayConfirm, isAdmin bool, err error) {
	u, err := getUserTx(ctx, tx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if u.State != store.UserStateActive {
		return false, false, nil
	}
	p, err := loadPrincipalTx(ctx, tx, u)
	if err != nil {
		return false, false, err
	}
	roles := p.RolesIn(networkID)
	isAdmin = p.IsOwner() || slices.Contains(roles, store.RoleNetworkAdmin)
	return isAdmin || slices.Contains(roles, store.RoleMember), isAdmin, nil
}

func loadCredentialTagsTx(ctx context.Context, tx *sql.Tx, networkID, credentialID store.ID) ([]store.ID, error) {
	var joined sql.NullString
	if err := tx.QueryRowContext(ctx,
		`SELECT group_concat(hex(tag_id), '') FROM preauth_credential_tags WHERE network_id = ? AND credential_id = ?`,
		networkID[:], credentialID[:]).Scan(&joined); err != nil {
		return nil, err
	}
	return parseTagIDs(joined.String)
}

// closeJoinRequestTx closes a request that is in the state from, or in any open
// state if from is empty.
func (s *Store) closeJoinRequestTx(ctx context.Context, tx *sql.Tx, networkID, requestID store.ID, from store.JoinState, outcome store.JoinOutcome, confirmedBy *store.ID, nowUnix int64) error {
	res, err := tx.ExecContext(ctx,
		`UPDATE join_requests
		 SET state = 'closed', outcome = ?, code_hmac = NULL, confirmed_by_user_id = COALESCE(?, confirmed_by_user_id), updated_at = ?, closed_at = ?
		 WHERE network_id = ? AND request_id = ? AND state <> 'closed' AND (? = '' OR state = ?)`,
		string(outcome), optionalIDBytes(confirmedBy), nowUnix, nowUnix, networkID[:], requestID[:], string(from), string(from))
	if err := mustAffectOne(res, err, store.ErrInvalidTransition); err != nil {
		return err
	}
	return s.checkFault("join_close")
}

// getClosedJoinTx reads the newest closed request of one operation of a device.
func getClosedJoinTx(ctx context.Context, tx *sql.Tx, machinePubKey [32]byte, clientOpID []byte) (*store.JoinRequest, error) {
	jr, err := scanJoinRequest(tx.QueryRowContext(ctx,
		`SELECT `+joinRequestColumns+` FROM join_requests
		 WHERE client_op_id = ? AND machine_pubkey = ? AND state = 'closed'
		 ORDER BY closed_at DESC, request_id DESC LIMIT 1`, clientOpID, machinePubKey[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return jr, err
}

// supersedeJoinTx closes an open request because its device started again.
func (s *Store) supersedeJoinTx(ctx context.Context, tx *sql.Tx, jr *store.JoinRequest, nowUnix int64, audit store.AuditInput) error {
	if nowUnix-jr.UpdatedAt < store.JoinReplaceIntervalSeconds {
		return store.ErrJoinRequestLimit
	}
	return s.voidJoinTx(ctx, tx, jr.NetworkID, jr.RequestID, nowUnix, audit, "superseded")
}

// CreateJoinRequest opens a login without a pre-auth key, or returns what became
// of it. The caller proved that it holds the machine key (ADR-205, ADR-206).
func (s *Store) CreateJoinRequest(ctx context.Context, params store.CreateJoinRequestParams) (*store.JoinRequestResult, error) {
	if params.RequestID.IsZero() || params.NetworkID.IsZero() ||
		params.MachinePubKey == ([32]byte{}) || params.NodePubKey == ([32]byte{}) ||
		(params.CodeHMAC != nil && *params.CodeHMAC == ([32]byte{})) ||
		len(params.ClientOpID) == 0 || len(params.ClientOpID) > store.MaxClientOpIDLen ||
		len(params.SuggestedName) > store.MaxSuggestedNameLen {
		return nil, fmt.Errorf("%w: invalid join request parameters", store.ErrInvalidInput)
	}
	if params.DiscoPubKey != nil && *params.DiscoPubKey == ([32]byte{}) {
		return nil, fmt.Errorf("%w: invalid disco key", store.ErrInvalidInput)
	}
	if err := checkAddOverflow(params.NowUnix, store.JoinCodeLifetimeSeconds); err != nil {
		return nil, err
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.JoinRequestResult
	err := s.withWriteTx(ctx, "create join request", func(tx *sql.Tx) (err error) {
		out, err = s.createJoinTx(ctx, tx, params)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) createJoinTx(ctx context.Context, tx *sql.Tx, params store.CreateJoinRequestParams) (*store.JoinRequestResult, error) {
	if _, err := getNetworkTx(ctx, tx, params.NetworkID); err != nil {
		return nil, err
	}
	purpose, nodeID, err := determineJoinPurposeTx(ctx, tx, params.NetworkID, params.MachinePubKey)
	if err != nil {
		return nil, err
	}
	if nodeID != nil {
		rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, *nodeID)
		if err != nil {
			return nil, err
		}
		if rec.Node.State == store.NodeStateActive && rec.ActiveKey.NodePubKey == params.NodePubKey && rec.ActiveKey.Usable(params.NowUnix) {
			return &store.JoinRequestResult{Node: rec}, nil
		}
	}

	open, err := getOpenJoinByMachineTx(ctx, tx, params.MachinePubKey)
	if err != nil {
		return nil, err
	}
	if open != nil && open.NetworkID != params.NetworkID {
		return nil, store.ErrMachineKeyUsed
	}
	// A device that used a pre-auth key before starts a new request with a login.
	if open != nil && open.CredentialID == nil && bytes.Equal(open.ClientOpID, params.ClientOpID) {
		if open.NodePubKey != params.NodePubKey {
			return nil, store.ErrConflict
		}
		if params.CodeHMAC == nil || open.State == store.JoinStateAwaitingApproval {
			return &store.JoinRequestResult{Request: open}, nil
		}
		return s.replaceJoinCodeTx(ctx, tx, open, params)
	}
	if open == nil {
		closed, err := getClosedJoinTx(ctx, tx, params.MachinePubKey, params.ClientOpID)
		if err != nil {
			return nil, err
		}
		if closed != nil && closed.CredentialID == nil {
			if closed.NetworkID != params.NetworkID || closed.NodePubKey != params.NodePubKey {
				return nil, store.ErrConflict
			}
			if *closed.Outcome == store.JoinOutcomeApproved {
				// The node of this login is not active any more, or its key ended.
				return nil, store.ErrInvalidTransition
			}
			if *closed.Outcome != store.JoinOutcomeExpired || params.CodeHMAC == nil {
				return &store.JoinRequestResult{Request: closed}, nil
			}
		}
	}
	if params.CodeHMAC == nil {
		return nil, store.ErrNotFound
	}
	if open != nil {
		if err := s.supersedeJoinTx(ctx, tx, open, params.NowUnix, params.Audit); err != nil {
			return nil, err
		}
	}

	if err := requireUnusedJoinKeysTx(ctx, tx, params.NetworkID, params.RequestID, nodeID, params.NodePubKey, params.DiscoPubKey); err != nil {
		return nil, err
	}
	if err := checkAwaitingUserLimitsTx(ctx, tx, params.NetworkID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO join_requests (
			request_id, network_id, purpose, node_id, machine_pubkey, node_pubkey, disco_pubkey,
			client_op_id, suggested_name, state, outcome, code_hmac, credential_id, confirmed_by_user_id,
			created_at, updated_at, expires_at, closed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'awaiting_user', NULL, ?, NULL, NULL, ?, ?, ?, NULL)`,
		params.RequestID[:], params.NetworkID[:], string(purpose), optionalIDBytes(nodeID),
		params.MachinePubKey[:], params.NodePubKey[:], optionalBytes32(params.DiscoPubKey),
		params.ClientOpID, params.SuggestedName, params.CodeHMAC[:],
		params.NowUnix, params.NowUnix, params.NowUnix+store.JoinCodeLifetimeSeconds); err != nil {
		return nil, err
	}
	return s.joinCreatedTx(ctx, tx, params.NetworkID, params.RequestID, params.Audit)
}

func (s *Store) replaceJoinCodeTx(ctx context.Context, tx *sql.Tx, open *store.JoinRequest, params store.CreateJoinRequestParams) (*store.JoinRequestResult, error) {
	if params.NowUnix-open.UpdatedAt < store.JoinReplaceIntervalSeconds {
		return nil, store.ErrJoinRequestLimit
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE join_requests SET code_hmac = ?, updated_at = ?, expires_at = ?
		 WHERE network_id = ? AND request_id = ? AND state = 'awaiting_user'`,
		params.CodeHMAC[:], params.NowUnix, params.NowUnix+store.JoinCodeLifetimeSeconds, open.NetworkID[:], open.RequestID[:])
	if err := mustAffectOne(res, err, store.ErrInvalidTransition); err != nil {
		return nil, err
	}
	return s.joinCreatedTx(ctx, tx, open.NetworkID, open.RequestID, params.Audit)
}

func (s *Store) joinCreatedTx(ctx context.Context, tx *sql.Tx, networkID, requestID store.ID, audit store.AuditInput) (*store.JoinRequestResult, error) {
	if err := s.insertAuditEvent(ctx, tx, &networkID, auditWithTarget(audit, requestID)); err != nil {
		return nil, err
	}
	jr, err := getJoinByIDTx(ctx, tx, networkID, requestID)
	if err != nil {
		return nil, err
	}
	return &store.JoinRequestResult{Request: jr}, nil
}

// enrollRequestRetryTx finds the request that an enrollment with a pre-auth key
// made before, or another open request of the same device. A closed request comes
// back only if it did not lead to a node.
func (s *Store) enrollRequestRetryTx(ctx context.Context, tx *sql.Tx, params store.EnrollNodeParams) (*store.JoinRequest, error) {
	jr, err := getOpenJoinByMachineTx(ctx, tx, params.MachinePubKey)
	if err != nil {
		return nil, err
	}
	if jr == nil {
		jr, err = getClosedJoinTx(ctx, tx, params.MachinePubKey, params.ClientOpID)
		if err != nil || jr == nil || jr.CredentialID == nil || *jr.Outcome == store.JoinOutcomeApproved {
			return nil, err
		}
	}
	if !params.AllowPending {
		return nil, store.ErrApprovalUnsupported
	}
	if jr.NetworkID != params.NetworkID {
		return nil, store.ErrMachineKeyUsed
	}
	if jr.CredentialID == nil || !bytes.Equal(jr.ClientOpID, params.ClientOpID) {
		return jr, nil
	}
	if jr.NodePubKey != params.NodePubKey ||
		(params.DiscoPubKey != nil && jr.DiscoPubKey != nil && *params.DiscoPubKey != *jr.DiscoPubKey) {
		return nil, store.ErrConflict
	}
	cred, err := scanPreAuthCredential(tx.QueryRowContext(ctx,
		`SELECT credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
		        reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by, `+keyTagIDs+`
		 FROM preauth_credentials WHERE network_id = ? AND credential_id = ?`,
		params.NetworkID[:], jr.CredentialID[:]))
	if err != nil {
		return nil, store.ErrInvalidCredential
	}
	if !store.VerifyPreAuthToken(params.Pepper, cred.VerifierVersion, cred.Salt, cred.LookupTag, cred.Verifier, params.PresentedToken) {
		return nil, store.ErrInvalidCredential
	}
	if cred.RevokedAt != nil {
		return nil, store.ErrCredentialRevoked
	}
	return jr, nil
}

// enrollPendingTx renews an existing node, which needs no second approval
// (ADR-206), or opens a request in a network that needs approval. It returns nil
// if the enrollment can make a node at once.
func (s *Store) enrollPendingTx(ctx context.Context, tx *sql.Tx, net *store.Network, cred *store.PreAuthCredential, params store.EnrollNodeParams) (*store.EnrollResult, error) {
	purpose, nodeID, err := determineJoinPurposeTx(ctx, tx, params.NetworkID, params.MachinePubKey)
	if err != nil {
		return nil, err
	}
	if purpose == store.JoinPurposeEnroll && !net.RequireApproval {
		return nil, nil
	}
	if len(params.NodeName) > store.MaxSuggestedNameLen {
		return nil, fmt.Errorf("%w: node name exceeds %d bytes", store.ErrInvalidInput, store.MaxSuggestedNameLen)
	}
	if err := checkAddOverflow(params.NowUnix, store.JoinApprovalWaitSeconds); err != nil {
		return nil, err
	}
	requestID, err := store.NewID()
	if err != nil {
		return nil, err
	}
	if err := requireUnusedJoinKeysTx(ctx, tx, params.NetworkID, requestID, nodeID, params.NodePubKey, params.DiscoPubKey); err != nil {
		return nil, err
	}
	if purpose == store.JoinPurposeEnroll {
		if err := checkAwaitingApprovalLimitTx(ctx, tx, params.NetworkID); err != nil {
			return nil, err
		}
	}
	if err := consumeCredentialTx(ctx, tx, cred, params.NetworkID, params.NowUnix); err != nil {
		return nil, err
	}

	if purpose == store.JoinPurposeReauth {
		audit := params.Audit
		audit.Action = store.AuditActionNodeReauth
		audit.TargetID = nodeID
		rec, err := s.reauthNodeTx(ctx, tx, net, &store.JoinRequest{
			NetworkID: params.NetworkID, NodeID: nodeID, MachinePubKey: params.MachinePubKey, NodePubKey: params.NodePubKey,
			DiscoPubKey: params.DiscoPubKey, ClientOpID: params.ClientOpID, CredentialID: &cred.CredentialID,
		}, params.NowUnix, audit)
		if err != nil {
			return nil, err
		}
		return &store.EnrollResult{Node: *rec, PolicyRevision: net.PolicyRevision + 1}, nil
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO join_requests (
			request_id, network_id, purpose, node_id, machine_pubkey, node_pubkey, disco_pubkey,
			client_op_id, suggested_name, state, outcome, code_hmac, credential_id, confirmed_by_user_id,
			created_at, updated_at, expires_at, closed_at
		) VALUES (?, ?, 'enroll', NULL, ?, ?, ?, ?, ?, 'awaiting_approval', NULL, NULL, ?, NULL, ?, ?, ?, NULL)`,
		requestID[:], params.NetworkID[:],
		params.MachinePubKey[:], params.NodePubKey[:], optionalBytes32(params.DiscoPubKey),
		params.ClientOpID, params.NodeName, cred.CredentialID[:],
		params.NowUnix, params.NowUnix, params.NowUnix+store.JoinApprovalWaitSeconds); err != nil {
		return nil, err
	}
	audit := params.Audit
	audit.Action = store.AuditActionJoinCreate
	audit.TargetType = "join_request"
	audit.TargetID = nil
	created, err := s.joinCreatedTx(ctx, tx, params.NetworkID, requestID, audit)
	if err != nil {
		return nil, err
	}
	return &store.EnrollResult{Pending: created.Request}, nil
}

// confirmableJoinTx finds the live request of a code for one account. Every
// reason to refuse looks like an unknown code (ADR-206).
func confirmableJoinTx(ctx context.Context, tx *sql.Tx, codeHMAC [32]byte, userID store.ID, nowUnix int64) (jr *store.JoinRequest, isAdmin bool, err error) {
	jr, err = getJoinByCodeTx(ctx, tx, codeHMAC)
	if err != nil {
		return nil, false, err
	}
	if jr.ExpiresAt <= nowUnix {
		return nil, false, store.ErrNotFound
	}
	mayConfirm, isAdmin, err := loadConfirmerTx(ctx, tx, userID, jr.NetworkID)
	if err != nil {
		return nil, false, err
	}
	if !mayConfirm {
		return nil, false, store.ErrNotFound
	}
	if jr.Purpose == store.JoinPurposeReauth && !isAdmin {
		rec, err := getNodeRecordTx(ctx, tx, jr.NetworkID, *jr.NodeID)
		if err != nil {
			return nil, false, err
		}
		if rec.Node.OwnerUserID == nil || *rec.Node.OwnerUserID != userID {
			return nil, false, store.ErrNotFound
		}
	}
	return jr, isAdmin, nil
}

// FindJoinRequestByCode looks up the request that userID may confirm with a code.
func (s *Store) FindJoinRequestByCode(ctx context.Context, codeHMAC [32]byte, userID store.ID, nowUnix int64) (*store.JoinRequest, error) {
	if codeHMAC == ([32]byte{}) || userID.IsZero() {
		return nil, store.ErrNotFound
	}
	var out *store.JoinRequest
	err := s.withReadTx(ctx, "find join request by code", func(tx *sql.Tx) error {
		jr, _, err := confirmableJoinTx(ctx, tx, codeHMAC, userID, nowUnix)
		out = jr
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ConfirmJoinRequest confirms a login code as a signed-in user (ADR-205, ADR-206).
func (s *Store) ConfirmJoinRequest(ctx context.Context, params store.ConfirmJoinRequestParams) (*store.JoinRequestResult, error) {
	if params.CodeHMAC == ([32]byte{}) || params.UserID.IsZero() {
		return nil, fmt.Errorf("%w: invalid join confirmation parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.JoinRequestResult
	err := s.withWriteTx(ctx, "confirm join request", func(tx *sql.Tx) error {
		jr, isAdmin, err := confirmableJoinTx(ctx, tx, params.CodeHMAC, params.UserID, params.NowUnix)
		if err != nil {
			return err
		}
		if params.MachinePubKey != jr.MachinePubKey {
			return store.ErrPrecondition
		}

		net, err := getNetworkTx(ctx, tx, jr.NetworkID)
		if err != nil {
			return err
		}
		approveNow := !net.RequireApproval || isAdmin || jr.Purpose == store.JoinPurposeReauth
		if !approveNow {
			if err := checkAddOverflow(params.NowUnix, store.JoinApprovalWaitSeconds); err != nil {
				return err
			}
			if err := checkAwaitingApprovalLimitTx(ctx, tx, jr.NetworkID); err != nil {
				return err
			}
			expiresAt := params.NowUnix + store.JoinApprovalWaitSeconds
			res, err := tx.ExecContext(ctx,
				`UPDATE join_requests
				 SET state = 'awaiting_approval', code_hmac = NULL, confirmed_by_user_id = ?, updated_at = ?, expires_at = ?
				 WHERE network_id = ? AND request_id = ? AND state = 'awaiting_user'`,
				params.UserID[:], params.NowUnix, expiresAt, jr.NetworkID[:], jr.RequestID[:])
			if err := mustAffectOne(res, err, store.ErrInvalidTransition); err != nil {
				return err
			}
			if err := s.insertAuditEvent(ctx, tx, &jr.NetworkID, auditWithTarget(params.Audit, jr.RequestID)); err != nil {
				return err
			}
			updated, err := getJoinByIDTx(ctx, tx, jr.NetworkID, jr.RequestID)
			if err != nil {
				return err
			}
			out = &store.JoinRequestResult{Request: updated}
			return nil
		}

		if jr.Purpose == store.JoinPurposeEnroll {
			if params.AllocateIPs == nil {
				return fmt.Errorf("%w: IP allocator is required", store.ErrInvalidInput)
			}
			// Close before creating the node so the cross-table trigger accepts the insert.
			if err := s.closeJoinRequestTx(ctx, tx, jr.NetworkID, jr.RequestID, store.JoinStateAwaitingUser, store.JoinOutcomeApproved, &params.UserID, params.NowUnix); err != nil {
				return err
			}
			ownerID := params.UserID
			rec, _, _, err := s.createNodeTx(ctx, tx, createNodeArgs{
				network:       net,
				nodeID:        jr.RequestID,
				machinePubKey: jr.MachinePubKey,
				nodePubKey:    jr.NodePubKey,
				discoPubKey:   jr.DiscoPubKey,
				baseName:      joinBaseName(jr),
				ownerUserID:   &ownerID,
				allocateIPs:   params.AllocateIPs,
				nowUnix:       params.NowUnix,
				audit:         auditWithTarget(params.Audit, jr.RequestID),
			})
			if err != nil {
				return err
			}
			updated, err := getJoinByIDTx(ctx, tx, jr.NetworkID, jr.RequestID)
			if err != nil {
				return err
			}
			out = &store.JoinRequestResult{Request: updated, Node: &rec}
			return nil
		}

		if err := s.closeJoinRequestTx(ctx, tx, jr.NetworkID, jr.RequestID, store.JoinStateAwaitingUser, store.JoinOutcomeApproved, &params.UserID, params.NowUnix); err != nil {
			return err
		}
		rec, err := s.reauthNodeTx(ctx, tx, net, jr, params.NowUnix, auditWithTarget(params.Audit, *jr.NodeID))
		if err != nil {
			return err
		}
		updated, err := getJoinByIDTx(ctx, tx, jr.NetworkID, jr.RequestID)
		if err != nil {
			return err
		}
		out = &store.JoinRequestResult{Request: updated, Node: rec}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ApproveJoinRequest approves an awaiting_approval request (ADR-205, ADR-206).
func (s *Store) ApproveJoinRequest(ctx context.Context, params store.ApproveJoinRequestParams) (*store.JoinRequestResult, error) {
	if params.NetworkID.IsZero() || params.RequestID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and request_id are required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.JoinRequestResult
	err := s.withWriteTx(ctx, "approve join request", func(tx *sql.Tx) error {
		jr, err := getJoinByIDTx(ctx, tx, params.NetworkID, params.RequestID)
		if err != nil {
			return err
		}
		if jr.State != store.JoinStateAwaitingApproval || jr.ExpiresAt <= params.NowUnix {
			return store.ErrInvalidTransition
		}
		if jr.ConfirmedByUserID != nil {
			mayConfirm, _, err := loadConfirmerTx(ctx, tx, *jr.ConfirmedByUserID, jr.NetworkID)
			if err != nil {
				return err
			}
			if !mayConfirm {
				return store.ErrInvalidTransition
			}
		}
		net, err := getNetworkTx(ctx, tx, jr.NetworkID)
		if err != nil {
			return err
		}

		if jr.Purpose == store.JoinPurposeEnroll {
			if params.AllocateIPs == nil {
				return fmt.Errorf("%w: IP allocator is required", store.ErrInvalidInput)
			}
			rawTags := slices.Clone(params.TagIDs)
			if jr.CredentialID != nil {
				credTags, err := loadCredentialTagsTx(ctx, tx, jr.NetworkID, *jr.CredentialID)
				if err != nil {
					return err
				}
				rawTags = append(rawTags, credTags...)
			}
			tagIDs, err := knownTagsTx(ctx, tx, jr.NetworkID, rawTags)
			if err != nil {
				return err
			}
			var ownerID *store.ID
			if len(tagIDs) == 0 && jr.ConfirmedByUserID != nil {
				id := *jr.ConfirmedByUserID
				ownerID = &id
			}
			// Close before creating the node so the cross-table trigger accepts the insert.
			if err := s.closeJoinRequestTx(ctx, tx, jr.NetworkID, jr.RequestID, store.JoinStateAwaitingApproval, store.JoinOutcomeApproved, nil, params.NowUnix); err != nil {
				return err
			}
			rec, _, _, err := s.createNodeTx(ctx, tx, createNodeArgs{
				network:       net,
				nodeID:        jr.RequestID,
				machinePubKey: jr.MachinePubKey,
				nodePubKey:    jr.NodePubKey,
				discoPubKey:   jr.DiscoPubKey,
				baseName:      joinBaseName(jr),
				ownerUserID:   ownerID,
				tagIDs:        tagIDs,
				allocateIPs:   params.AllocateIPs,
				nowUnix:       params.NowUnix,
				audit:         auditWithTarget(params.Audit, jr.RequestID),
			})
			if err != nil {
				return err
			}
			if jr.CredentialID != nil {
				if err := upsertRetryBindingTx(ctx, tx, jr.ClientOpID, jr.MachinePubKey, *jr.CredentialID, jr.NetworkID, jr.NodePubKey, jr.RequestID, params.NowUnix); err != nil {
					return err
				}
			}
			updated, err := getJoinByIDTx(ctx, tx, jr.NetworkID, jr.RequestID)
			if err != nil {
				return err
			}
			out = &store.JoinRequestResult{Request: updated, Node: &rec}
			return nil
		}

		if len(params.TagIDs) > 0 {
			return fmt.Errorf("%w: tags cannot be changed on re-authentication", store.ErrInvalidInput)
		}
		if err := s.closeJoinRequestTx(ctx, tx, jr.NetworkID, jr.RequestID, store.JoinStateAwaitingApproval, store.JoinOutcomeApproved, nil, params.NowUnix); err != nil {
			return err
		}
		rec, err := s.reauthNodeTx(ctx, tx, net, jr, params.NowUnix, auditWithTarget(params.Audit, *jr.NodeID))
		if err != nil {
			return err
		}
		updated, err := getJoinByIDTx(ctx, tx, jr.NetworkID, jr.RequestID)
		if err != nil {
			return err
		}
		out = &store.JoinRequestResult{Request: updated, Node: rec}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) reauthNodeTx(ctx context.Context, tx *sql.Tx, net *store.Network, jr *store.JoinRequest, nowUnix int64, audit store.AuditInput) (*store.NodeRecord, error) {
	if jr.NodeID == nil {
		return nil, store.ErrStorage
	}
	rec, err := getNodeRecordTx(ctx, tx, net.NetworkID, *jr.NodeID)
	if err != nil {
		return nil, err
	}
	if rec.Node.State != store.NodeStateActive && rec.Node.State != store.NodeStateExpired {
		return nil, store.ErrInvalidTransition
	}
	if rec.Node.MachinePubKey != jr.MachinePubKey {
		return nil, store.ErrConflict
	}
	if jr.CredentialID != nil {
		credTags, err := loadCredentialTagsTx(ctx, tx, jr.NetworkID, *jr.CredentialID)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(rec.TagIDs, credTags) {
			return nil, store.ErrConflict
		}
	}
	if err := checkAddOverflow(nowUnix, net.NodeKeyLifetimeS); err != nil {
		return nil, err
	}
	if jr.DiscoPubKey != nil {
		if err := requireUnusedDiscoKey(ctx, tx, net.NetworkID, rec.Node.NodeID, *jr.DiscoPubKey); err != nil {
			return nil, err
		}
	}

	if err := replaceActiveNodeKeyTx(ctx, tx, net.NetworkID, rec.Node.NodeID, jr.NodePubKey, jr.DiscoPubKey, nowUnix, nowUnix+net.NodeKeyLifetimeS); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET state = 'active', updated_at = ? WHERE network_id = ? AND node_id = ?`,
		nowUnix, net.NetworkID[:], rec.Node.NodeID[:]); err != nil {
		return nil, err
	}
	if rec.Node.State != store.NodeStateActive {
		if err := checkPolicyCapacityTx(ctx, tx, net.NetworkID); err != nil {
			return nil, err
		}
	}
	if jr.CredentialID != nil {
		if err := upsertRetryBindingTx(ctx, tx, jr.ClientOpID, jr.MachinePubKey, *jr.CredentialID, jr.NetworkID, jr.NodePubKey, rec.Node.NodeID, nowUnix); err != nil {
			return nil, err
		}
	}
	return s.finishKeyChangeTx(ctx, tx, net.NetworkID, rec.Node.NodeID, store.NodeReauthChangeKind, nowUnix, audit)
}

// replaceActiveNodeKeyTx marks the node's current key superseded and inserts a
// new current key expiring at expiresAt.
func replaceActiveNodeKeyTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, nodePubKey [32]byte, discoPubKey *[32]byte, nowUnix, expiresAt int64) error {
	res, err := tx.ExecContext(ctx,
		`UPDATE node_public_keys SET superseded_at = ?
		 WHERE network_id = ? AND node_id = ? AND superseded_at IS NULL`,
		nowUnix, networkID[:], nodeID[:])
	if err := mustAffectOne(res, err, store.ErrStorage); err != nil {
		return err
	}
	keyID, err := store.NewID()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO node_public_keys (key_id, network_id, node_id, node_pubkey, disco_pubkey, created_at, expires_at, superseded_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
		keyID[:], networkID[:], nodeID[:], nodePubKey[:], optionalBytes32(discoPubKey), nowUnix, expiresAt)
	return err
}

func (s *Store) finishKeyChangeTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, changeKind string, nowUnix int64, audit store.AuditInput) (*store.NodeRecord, error) {
	if _, err := s.insertRelayRevocationTx(ctx, tx, networkID, nodeID, nowUnix, store.RelayRevocationKeyRotated); err != nil {
		return nil, err
	}
	return s.nodeChangedTx(ctx, tx, networkID, nodeID, changeKind, nowUnix, audit)
}

// RejectJoinRequest closes an open join request as rejected. A consumed single-use
// pre-auth key remains consumed (ADR-206).
func (s *Store) RejectJoinRequest(ctx context.Context, params store.RejectJoinRequestParams) (*store.JoinRequest, error) {
	if params.NetworkID.IsZero() || params.RequestID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and request_id are required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.JoinRequest
	err := s.withWriteTx(ctx, "reject join request", func(tx *sql.Tx) error {
		jr, err := getJoinByIDTx(ctx, tx, params.NetworkID, params.RequestID)
		if err != nil {
			return err
		}
		if jr.State == store.JoinStateClosed {
			return store.ErrInvalidTransition
		}
		if err := s.closeJoinRequestTx(ctx, tx, params.NetworkID, params.RequestID, "", store.JoinOutcomeRejected, nil, params.NowUnix); err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, &params.NetworkID, auditWithTarget(params.Audit, params.RequestID)); err != nil {
			return err
		}
		out, err = getJoinByIDTx(ctx, tx, params.NetworkID, params.RequestID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// visibleJoinRequests limits queries over join_requests j: staff see all rows of
// their network, and a member sees only those they confirmed.
func (g *guard) visibleJoinRequests(query string, args []any) (string, []any) {
	if g == nil {
		return query, args
	}
	from, hash := g.roles(`= j.network_id`)
	return query + from + ` AND (g.role = 'owner' OR (g.network_id = j.network_id
			AND (g.role IN ('network-admin', 'network-auditor') OR (g.role = 'member' AND j.confirmed_by_user_id = g.user_id)))))`, append(args, hash)
}

// GetJoinRequest reads one join request of a network.
func (s *Store) GetJoinRequest(ctx context.Context, networkID, requestID store.ID) (*store.JoinRequest, error) {
	if networkID.IsZero() || requestID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and request_id are required", store.ErrInvalidInput)
	}
	query, args := s.guard.visibleJoinRequests(
		`SELECT `+joinRequestColumns+` FROM join_requests j WHERE j.network_id = ? AND j.request_id = ?`,
		[]any{networkID[:], requestID[:]})
	var out *store.JoinRequest
	err := s.withReadTx(ctx, "get join request", func(tx *sql.Tx) error {
		jr, err := scanJoinRequest(tx.QueryRowContext(ctx, query, args...))
		if err != nil {
			return err
		}
		out = jr
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListJoinRequests lists open awaiting_approval requests of a network.
func (s *Store) ListJoinRequests(ctx context.Context, networkID store.ID, req store.PageRequest) (*store.Page[store.JoinRequest], error) {
	if networkID.IsZero() {
		return nil, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(
		`SELECT `+joinRequestColumns+` FROM join_requests j WHERE j.network_id = ? AND j.state = 'awaiting_approval'`,
		"j.created_at", "j.request_id", req,
		func(q string, _ []any) (string, []any) {
			return s.guard.visibleJoinRequests(q, []any{networkID[:]})
		})
	if err != nil {
		return nil, err
	}

	var items []store.JoinRequest
	var nextCursor string
	err = s.withReadTx(ctx, "list join requests", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			jr, err := scanJoinRequest(rows)
			if err != nil {
				return err
			}
			items = append(items, *jr)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			nextCursor = encodeTimeIDCursor(last.CreatedAt, last.RequestID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.JoinRequest]{Items: items, NextCursor: nextCursor}, nil
}

type joinRef struct{ networkID, requestID store.ID }

func queryJoinRefs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]joinRef, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []joinRef
	for rows.Next() {
		var netB, idB []byte
		if err := rows.Scan(&netB, &idB); err != nil {
			return nil, err
		}
		var r joinRef
		if r.networkID, err = bytesToID(netB); err != nil {
			return nil, err
		}
		if r.requestID, err = bytesToID(idB); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MaintainJoinRequests expires overdue open requests and deletes closed rows past
// ClosedJoinRetentionSeconds, bounded to limit rows in total.
func (s *Store) MaintainJoinRequests(ctx context.Context, nowUnix int64, limit int) (int64, error) {
	if nowUnix < math.MinInt64+store.ClosedJoinRetentionSeconds {
		return 0, store.ErrInvalidInput
	}
	if limit <= 0 || limit > store.MaxMaintenanceBatchRows {
		limit = store.MaxMaintenanceBatchRows
	}
	var due []joinRef
	if err := s.withReadTx(ctx, "find expired join requests", func(tx *sql.Tx) (err error) {
		due, err = queryJoinRefs(ctx, tx,
			`SELECT network_id, request_id FROM join_requests
			 WHERE state <> 'closed' AND expires_at <= ?
			 ORDER BY expires_at, request_id LIMIT ?`, nowUnix, limit)
		return err
	}); err != nil {
		return 0, err
	}

	var done int64
	for _, r := range due {
		err := s.withWriteTx(ctx, "expire join request", func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx,
				`UPDATE join_requests
				 SET state = 'closed', outcome = 'expired', code_hmac = NULL, updated_at = ?, closed_at = ?
				 WHERE network_id = ? AND request_id = ? AND state <> 'closed' AND expires_at <= ?`,
				nowUnix, nowUnix, r.networkID[:], r.requestID[:], nowUnix)
			if err := mustAffectOne(res, err, store.ErrInvalidTransition); err != nil {
				return err
			}
			id := r.requestID
			return s.insertAuditEvent(ctx, tx, &r.networkID, store.AuditInput{
				Actor:        store.AuditActorJoinExpiry,
				Action:       store.AuditActionJoinExpire,
				TargetType:   "join_request",
				TargetID:     &id,
				Outcome:      "success",
				MetadataJSON: `{}`,
				OccurredAt:   nowUnix,
			})
		})
		if errors.Is(err, store.ErrInvalidTransition) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return done, err
		}
		done++
	}

	remaining := int64(limit) - done
	if remaining <= 0 {
		return done, nil
	}
	cutoff := nowUnix - store.ClosedJoinRetentionSeconds
	var deleted int64
	if err := s.withWriteTx(ctx, "prune closed join requests", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM join_requests
			 WHERE request_id IN (
			   SELECT request_id FROM join_requests
			   WHERE state = 'closed' AND closed_at <= ?
			   ORDER BY closed_at, request_id LIMIT ?
			 )`, cutoff, remaining)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	}); err != nil {
		return done, err
	}
	return done + deleted, nil
}

func (s *Store) voidJoinTx(ctx context.Context, tx *sql.Tx, networkID, requestID store.ID, nowUnix int64, audit store.AuditInput, reason string) error {
	if err := s.closeJoinRequestTx(ctx, tx, networkID, requestID, "", store.JoinOutcomeVoided, nil, nowUnix); err != nil {
		return err
	}
	return s.insertAuditEvent(ctx, tx, &networkID, store.AuditInput{
		Actor: audit.Actor, Action: store.AuditActionJoinVoid, TargetType: "join_request", TargetID: &requestID,
		Outcome: "success", MetadataJSON: `{"reason":"` + reason + `"}`, OccurredAt: audit.OccurredAt,
	})
}

// voidUserJoinRequestsTx closes open requests confirmed by userID or re-authenticating
// a node owned by userID as voided (ADR-206).
func (s *Store) voidUserJoinRequestsTx(ctx context.Context, tx *sql.Tx, userID store.ID, nowUnix int64, audit store.AuditInput) error {
	refs, err := queryJoinRefs(ctx, tx,
		`SELECT j.network_id, j.request_id FROM join_requests j
		 WHERE j.state <> 'closed'
		   AND (j.confirmed_by_user_id = ?
		        OR EXISTS (SELECT 1 FROM nodes n WHERE n.network_id = j.network_id AND n.node_id = j.node_id AND n.owner_user_id = ?))
		 ORDER BY j.network_id, j.request_id`,
		userID[:], userID[:])
	if err != nil {
		return err
	}
	for _, r := range refs {
		if err := s.voidJoinTx(ctx, tx, r.networkID, r.requestID, nowUnix, audit, "userDeleted"); err != nil {
			return err
		}
	}
	return nil
}

// deleteNetworkJoinRequestsTx closes open requests as voided and deletes all
// join_requests rows of networkID before the network row is removed.
func (s *Store) deleteNetworkJoinRequestsTx(ctx context.Context, tx *sql.Tx, networkID store.ID, audit store.AuditInput) error {
	open, err := queryJoinRefs(ctx, tx,
		`SELECT network_id, request_id FROM join_requests WHERE network_id = ? AND state <> 'closed' ORDER BY request_id`,
		networkID[:])
	if err != nil {
		return err
	}
	for _, r := range open {
		if err := s.voidJoinTx(ctx, tx, r.networkID, r.requestID, audit.OccurredAt, audit, "networkDeleted"); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM join_requests WHERE network_id = ?`, networkID[:])
	return err
}
