package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/netip"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (s *Store) EnrollNode(ctx context.Context, params store.EnrollNodeParams) (*store.EnrollResult, error) {
	if params.NetworkID.IsZero() || len(params.ClientOpID) == 0 || len(params.ClientOpID) > store.MaxClientOpIDLen || params.NodeName == "" || len(params.PresentedToken) == 0 {
		return nil, fmt.Errorf("%w: invalid enrollment parameters", store.ErrInvalidInput)
	}
	if params.DiscoPubKey != nil && *params.DiscoPubKey == ([32]byte{}) {
		return nil, fmt.Errorf("%w: invalid disco key", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}
	retention := params.RetryRetention
	if retention <= 0 {
		retention = store.DefaultRetryRetentionSeconds
	}

	var result *store.EnrollResult
	err := s.withWriteTx(ctx, "enroll node", func(tx *sql.Tx) error {
		net, err := scanNetwork(tx.QueryRowContext(
			ctx,
			`SELECT network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at
			 FROM networks WHERE network_id = ?`,
			params.NetworkID[:],
		))
		if err != nil {
			return err
		}
		// Check ADR-032 identity-bound retry binding within retention window.
		retryHit, err := s.tryEnrollmentRetry(ctx, tx, params, retention)
		if err != nil {
			return err
		}
		if retryHit != nil {
			retryHit.PolicyRevision = net.PolicyRevision
			result = retryHit
			return nil
		}
		if net.RequireApproval && !params.AllowPending {
			return store.ErrApprovalUnsupported
		}
		open, err := s.enrollRequestRetryTx(ctx, tx, params)
		if err != nil {
			return err
		}
		if open != nil && open.CredentialID != nil && bytes.Equal(open.ClientOpID, params.ClientOpID) {
			result = &store.EnrollResult{Pending: open, Replayed: true}
			return nil
		}

		cred, err := verifyPreAuthCredentialTx(ctx, tx, params.NetworkID, params.Pepper, params.PresentedToken, params.NowUnix)
		if err != nil {
			return err
		}
		if open != nil {
			if err := s.supersedeJoinTx(ctx, tx, open, params.NowUnix, params.Audit); err != nil {
				return err
			}
		}
		// An operator with a leaked key needs the nodes that joined with it (AB-01).
		params.Audit, err = withMetadata(params.Audit, map[string]any{store.AuditKeyPreAuthKeyID: cred.CredentialID.String()})
		if err != nil {
			return err
		}
		if params.AllowPending {
			result, err = s.enrollPendingTx(ctx, tx, net, cred, params)
			if result != nil || err != nil {
				return err
			}
		}
		if params.AllocateIPs == nil && (params.StaticIPv4 == nil || params.StaticIPv6 == nil) {
			return fmt.Errorf("%w: IP allocator or static addresses are required", store.ErrInvalidInput)
		}

		if err := consumeCredentialTx(ctx, tx, cred, params.NetworkID, params.NowUnix); err != nil {
			return err
		}

		nodeID, err := store.NewID()
		if err != nil {
			return err
		}
		rec, newRev, commitPos, err := s.createNodeTx(ctx, tx, createNodeArgs{
			network:       net,
			nodeID:        nodeID,
			machinePubKey: params.MachinePubKey,
			nodePubKey:    params.NodePubKey,
			discoPubKey:   params.DiscoPubKey,
			baseName:      params.NodeName,
			tagIDs:        cred.TagIDs,
			allocateIPs:   params.AllocateIPs,
			staticIPv4:    params.StaticIPv4,
			staticIPv6:    params.StaticIPv6,
			nowUnix:       params.NowUnix,
			audit:         params.Audit,
		})
		if err != nil {
			return err
		}

		if err := upsertRetryBindingTx(ctx, tx, params.ClientOpID, params.MachinePubKey, cred.CredentialID, params.NetworkID, params.NodePubKey, nodeID, params.NowUnix); err != nil {
			return err
		}

		result = &store.EnrollResult{
			Node:           rec,
			PolicyRevision: newRev,
			CommitPos:      commitPos,
			Replayed:       false,
		}
		return nil
	})
	return result, err
}

func verifyPreAuthCredentialTx(ctx context.Context, tx *sql.Tx, networkID store.ID, pepper [32]byte, presentedToken []byte, nowUnix int64) (*store.PreAuthCredential, error) {
	// Fresh credential verification via network-scoped HMAC lookup tag + constant-time salted SHA-256 verifier (ADR-061, ADR-062).
	lookupTag := store.ComputeLookupTag(pepper, presentedToken)
	cred, err := scanPreAuthCredential(tx.QueryRowContext(
		ctx,
		`SELECT credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
		        reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by, `+keyTagIDs+`
		 FROM preauth_credentials WHERE network_id = ? AND lookup_tag = ?`,
		networkID[:], lookupTag[:],
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrInvalidCredential
		}
		return nil, err
	}
	if !store.VerifyPreAuthToken(pepper, cred.VerifierVersion, cred.Salt, cred.LookupTag, cred.Verifier, presentedToken) {
		return nil, store.ErrInvalidCredential
	}
	if cred.RevokedAt != nil {
		return nil, store.ErrCredentialRevoked
	}
	if cred.ExpiresAt <= nowUnix {
		return nil, store.ErrCredentialExpired
	}
	if !cred.Reusable && (cred.ConsumedAt != nil || cred.UseCount > 0) {
		return nil, store.ErrCredentialConsumed
	}
	return cred, nil
}

func consumeCredentialTx(ctx context.Context, tx *sql.Tx, cred *store.PreAuthCredential, networkID store.ID, nowUnix int64) error {
	var updateRes sql.Result
	var err error
	if cred.Reusable {
		updateRes, err = tx.ExecContext(
			ctx,
			`UPDATE preauth_credentials SET use_count = use_count + 1
			 WHERE credential_id = ? AND network_id = ? AND revoked_at IS NULL AND expires_at > ?`,
			cred.CredentialID[:], networkID[:], nowUnix,
		)
	} else {
		updateRes, err = tx.ExecContext(
			ctx,
			`UPDATE preauth_credentials SET consumed_at = ?, use_count = use_count + 1
			 WHERE credential_id = ? AND network_id = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ? AND use_count = 0`,
			nowUnix, cred.CredentialID[:], networkID[:], nowUnix,
		)
	}
	if err != nil {
		return err
	}
	affected, err := updateRes.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return store.ErrCredentialConsumed
	}
	return nil
}

func upsertRetryBindingTx(ctx context.Context, tx *sql.Tx, clientOpID []byte, machinePubKey [32]byte, credentialID, networkID store.ID, nodePubKey [32]byte, nodeID store.ID, nowUnix int64) error {
	// Replace expired retry binding if (client_op_id, machine_pubkey) existed past retention;
	// otherwise insert fresh binding.
	_, err := tx.ExecContext(
		ctx,
		`INSERT INTO enrollment_retry_bindings (client_op_id, machine_pubkey, credential_id, network_id, node_pubkey, node_id, committed_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(client_op_id, machine_pubkey) DO UPDATE SET
		   credential_id = excluded.credential_id,
		   network_id = excluded.network_id,
		   node_pubkey = excluded.node_pubkey,
		   node_id = excluded.node_id,
		   committed_at = excluded.committed_at`,
		clientOpID, machinePubKey[:], credentialID[:], networkID[:], nodePubKey[:], nodeID[:], nowUnix,
	)
	return err
}

type createNodeArgs struct {
	network       *store.Network
	nodeID        store.ID
	machinePubKey [32]byte
	nodePubKey    [32]byte
	discoPubKey   *[32]byte
	baseName      string
	ownerUserID   *store.ID
	tagIDs        []store.ID
	allocateIPs   store.IPAllocator
	staticIPv4    *[4]byte
	staticIPv6    *[16]byte
	nowUnix       int64
	audit         store.AuditInput
}

// createNodeTx inserts a node, its tags, key, address allocation, revision bump,
// audit event, and outbox row inside the caller's write transaction.
func (s *Store) createNodeTx(ctx context.Context, tx *sql.Tx, args createNodeArgs) (store.NodeRecord, uint64, int64, error) {
	if len(args.tagIDs) > 0 && args.ownerUserID != nil {
		return store.NodeRecord{}, 0, 0, store.ErrNodeTagged
	}
	if args.allocateIPs == nil && (args.staticIPv4 == nil || args.staticIPv6 == nil) {
		return store.NodeRecord{}, 0, 0, fmt.Errorf("%w: IP allocator or static addresses are required", store.ErrInvalidInput)
	}

	// Allocate IPv4 and IPv6 addresses inside the serialized BEGIN IMMEDIATE write transaction (ADR-031).
	var ipv4 [4]byte
	var ipv6 [16]byte
	if args.allocateIPs != nil {
		used4, used6, err := loadUsedAddresses(ctx, tx, args.network.NetworkID)
		if err != nil {
			return store.NodeRecord{}, 0, 0, err
		}
		ipv4, ipv6, err = args.allocateIPs(args.network.IPv4Prefix, args.network.IPv6ULAPrefix, used4, used6)
		if err != nil {
			return store.NodeRecord{}, 0, 0, err
		}
	} else {
		ipv4 = *args.staticIPv4
		ipv6 = *args.staticIPv6
	}

	// Names are read only after the credential/request is verified, so an unauthenticated
	// request cannot make the controller scan a network's nodes (AB-04).
	nodeName, err := uniqueEnrollmentNodeName(ctx, tx, args.network.NetworkID, args.baseName)
	if err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	keyID, err := store.NewID()
	if err != nil {
		return store.NodeRecord{}, 0, 0, err
	}
	allocID, err := store.NewID()
	if err != nil {
		return store.NodeRecord{}, 0, 0, err
	}
	// ADR-061 stores timestamps as signed seconds; never commit a wrapped key expiry (AB-13).
	if args.nowUnix > math.MaxInt64-args.network.NodeKeyLifetimeS {
		return store.NodeRecord{}, 0, 0, fmt.Errorf("%w: node key expiry exceeds timestamp range", store.ErrInvalidInput)
	}
	keyExpiresAt := args.nowUnix + args.network.NodeKeyLifetimeS

	var ownerArg any
	if args.ownerUserID != nil {
		ownerArg = args.ownerUserID[:]
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, owner_user_id, created_at, updated_at, removed_at)
		 VALUES (?, ?, ?, 'active', ?, ?, ?, ?, NULL)`,
		args.nodeID[:], args.network.NetworkID[:], args.machinePubKey[:], nodeName, ownerArg, args.nowUnix, args.nowUnix,
	); err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	if err := s.checkFault("node_tags"); err != nil {
		return store.NodeRecord{}, 0, 0, err
	}
	if err := addNodeTagsTx(ctx, tx, args.network.NetworkID, args.nodeID, args.tagIDs); err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	var discoArg any
	if args.discoPubKey != nil {
		if err := requireUnusedDiscoKey(ctx, tx, args.network.NetworkID, args.nodeID, *args.discoPubKey); err != nil {
			return store.NodeRecord{}, 0, 0, err
		}
		discoArg = args.discoPubKey[:]
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO node_public_keys (key_id, network_id, node_id, node_pubkey, disco_pubkey, created_at, expires_at, superseded_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
		keyID[:], args.network.NetworkID[:], args.nodeID[:], args.nodePubKey[:], discoArg, args.nowUnix, keyExpiresAt,
	); err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO address_allocations (allocation_id, network_id, node_id, ipv4, ipv6, allocated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		allocID[:], args.network.NetworkID[:], args.nodeID[:], ipv4[:], ipv6[:], args.nowUnix,
	); err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	newRev, err := s.incrementPolicyRevision(ctx, tx, args.network.NetworkID, args.nowUnix)
	if err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	if err := checkPolicyCapacityTx(ctx, tx, args.network.NetworkID); err != nil {
		return store.NodeRecord{}, 0, 0, err
	}
	audit := args.audit
	if audit.TargetID == nil {
		id := args.nodeID
		audit.TargetID = &id
	}
	netID := args.network.NetworkID
	if err := s.insertAuditEvent(ctx, tx, &netID, addPolicyWarnings(ctx, tx, netID, audit, args.nowUnix)); err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	commitPos, err := s.insertOutboxEvent(ctx, tx, args.network.NetworkID, newRev, &args.nodeID, "node.enrolled", args.nowUnix)
	if err != nil {
		return store.NodeRecord{}, 0, 0, err
	}

	return store.NodeRecord{
		Node: store.Node{
			NodeID:        args.nodeID,
			NetworkID:     args.network.NetworkID,
			MachinePubKey: args.machinePubKey,
			State:         store.NodeStateActive,
			Name:          nodeName,
			CreatedAt:     args.nowUnix,
			UpdatedAt:     args.nowUnix,
			OwnerUserID:   args.ownerUserID,
		},
		ActiveKey: store.NodePublicKey{
			KeyID:       keyID,
			NetworkID:   args.network.NetworkID,
			NodeID:      args.nodeID,
			NodePubKey:  args.nodePubKey,
			DiscoPubKey: args.discoPubKey,
			CreatedAt:   args.nowUnix,
			ExpiresAt:   keyExpiresAt,
		},
		Allocation: store.AddressAllocation{
			AllocationID: allocID,
			NetworkID:    args.network.NetworkID,
			NodeID:       args.nodeID,
			IPv4:         ipv4,
			IPv6:         ipv6,
			AllocatedAt:  args.nowUnix,
		},
		TagIDs: args.tagIDs,
	}, newRev, commitPos, nil
}

// uniqueEnrollmentNodeName keeps name allocation inside the serialized enrollment transaction.
// Trying one more suffix than there are existing network nodes guarantees a free candidate (ADR-096).
func uniqueEnrollmentNodeName(ctx context.Context, tx *sql.Tx, networkID store.ID, base string) (string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM nodes WHERE network_id = ?`, networkID[:])
	if err != nil {
		return "", err
	}
	occupied := make(map[string]struct{})
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return "", err
		}
		occupied[name] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return "", err
	}
	if err := rows.Close(); err != nil {
		return "", err
	}
	if _, exists := occupied[base]; !exists {
		return base, nil
	}
	for suffix := 2; suffix <= len(occupied)+2; suffix++ {
		candidate := fmt.Sprintf("%s-%d", base, suffix)
		if _, exists := occupied[candidate]; !exists {
			return candidate, nil
		}
	}
	return "", store.ErrConflict
}

func (s *Store) tryEnrollmentRetry(ctx context.Context, tx *sql.Tx, params store.EnrollNodeParams, retention int64) (*store.EnrollResult, error) {
	var credIDB, netIDB, nodePubB, nodeIDB []byte
	var committedAt int64
	err := tx.QueryRowContext(
		ctx,
		`SELECT credential_id, network_id, node_pubkey, node_id, committed_at
		 FROM enrollment_retry_bindings WHERE client_op_id = ? AND machine_pubkey = ?`,
		params.ClientOpID, params.MachinePubKey[:],
	).Scan(&credIDB, &netIDB, &nodePubB, &nodeIDB, &committedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	// Expired retry binding (> retention window): fall through to normal enrollment checks (ADR-061).
	if params.NowUnix-committedAt > retention {
		return nil, nil
	}

	boundCredID, err := bytesToID(credIDB)
	if err != nil {
		return nil, err
	}
	boundNetID, err := bytesToID(netIDB)
	if err != nil {
		return nil, err
	}
	boundNodePub, err := bytesTo32(nodePubB)
	if err != nil {
		return nil, err
	}
	boundNodeID, err := bytesToID(nodeIDB)
	if err != nil {
		return nil, err
	}

	if boundNetID != params.NetworkID || boundNodePub != params.NodePubKey {
		return nil, store.ErrConflict
	}

	// Verify presented credential matches the bound credential_id using constant-time verification.
	cred, err := scanPreAuthCredential(tx.QueryRowContext(
		ctx,
		`SELECT credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
		        reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by, `+keyTagIDs+`
		 FROM preauth_credentials WHERE network_id = ? AND credential_id = ?`,
		params.NetworkID[:], boundCredID[:],
	))
	if err != nil {
		return nil, store.ErrInvalidCredential
	}
	if !store.VerifyPreAuthToken(params.Pepper, cred.VerifierVersion, cred.Salt, cred.LookupTag, cred.Verifier, params.PresentedToken) {
		return nil, store.ErrInvalidCredential
	}
	if cred.RevokedAt != nil {
		return nil, store.ErrCredentialRevoked
	}

	rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, boundNodeID)
	if err != nil {
		return nil, err
	}
	// A replay admits the node like AUTHENTICATE does, so an expired key fails closed (AB-13).
	if rec.Node.State != store.NodeStateActive || !rec.ActiveKey.Usable(params.NowUnix) {
		return nil, store.ErrInvalidTransition
	}
	// ADR-173: a retry never changes a stored disco key. A node without one
	// registers it later on its stream, so a missing side is no conflict.
	if params.DiscoPubKey != nil && rec.ActiveKey.DiscoPubKey != nil && *params.DiscoPubKey != *rec.ActiveKey.DiscoPubKey {
		return nil, store.ErrConflict
	}

	return &store.EnrollResult{
		Node:     *rec,
		Replayed: true,
	}, nil
}

func loadUsedAddresses(ctx context.Context, tx *sql.Tx, networkID store.ID) ([][4]byte, [][16]byte, error) {
	rows, err := tx.QueryContext(
		ctx,
		`SELECT ipv4, ipv6 FROM node_address_reservations WHERE network_id = ?`,
		networkID[:],
	)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()

	var v4 [][4]byte
	var v6 [][16]byte
	for rows.Next() {
		var b4, b6 []byte
		if err := rows.Scan(&b4, &b6); err != nil {
			return nil, nil, err
		}
		a4, err := bytesTo4(b4)
		if err != nil {
			return nil, nil, err
		}
		a6, err := bytesTo16(b6)
		if err != nil {
			return nil, nil, err
		}
		v4 = append(v4, a4)
		v6 = append(v6, a6)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return v4, v6, nil
}

func (s *Store) GetNode(ctx context.Context, networkID, nodeID store.ID) (*store.NodeRecord, error) {
	if networkID.IsZero() || nodeID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and node_id are required", store.ErrInvalidInput)
	}
	var out *store.NodeRecord
	err := s.withReadTx(ctx, "get node", func(tx *sql.Tx) error {
		rec, err := getNodeRecordTx(ctx, tx, networkID, nodeID)
		if err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

func (s *Store) GetNodeByMachinePubKey(ctx context.Context, machinePubKey [32]byte) (*store.NodeRecord, error) {
	var out *store.NodeRecord
	err := s.withReadTx(ctx, "get node by machine pubkey", func(tx *sql.Tx) error {
		var nodeIDB, netIDB []byte
		if err := tx.QueryRowContext(
			ctx,
			`SELECT node_id, network_id FROM nodes WHERE machine_pubkey = ?`,
			machinePubKey[:],
		).Scan(&nodeIDB, &netIDB); err != nil {
			return err
		}
		nid, err := bytesToID(netIDB)
		if err != nil {
			return err
		}
		id, err := bytesToID(nodeIDB)
		if err != nil {
			return err
		}
		rec, err := getNodeRecordTx(ctx, tx, nid, id)
		if err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

func (s *Store) ListNodes(ctx context.Context, networkID store.ID, req store.PageRequest) (*store.Page[store.NodeRecord], error) {
	return s.FilterNodes(ctx, networkID, store.NodeFilter{}, req)
}

// FilterNodes lists the nodes of a network that match the filter.
func (s *Store) FilterNodes(ctx context.Context, networkID store.ID, filter store.NodeFilter, req store.PageRequest) (*store.Page[store.NodeRecord], error) {
	if networkID.IsZero() {
		return nil, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(nodeRecordQuery+` WHERE n.network_id = ?`, "n.created_at", "n.node_id", req, func(q string, _ []any) (string, []any) {
		args := []any{networkID[:]}
		if filter.State != "" {
			q, args = q+` AND n.state = ?`, append(args, string(filter.State))
		}
		if filter.TagID != nil {
			q, args = q+` AND EXISTS(SELECT 1 FROM node_tags t WHERE t.network_id = n.network_id AND t.node_id = n.node_id AND t.tag_id = ?)`, append(args, filter.TagID[:])
		}
		if filter.OwnerID != nil {
			q, args = q+` AND n.owner_user_id = ?`, append(args, filter.OwnerID[:])
		}
		return s.guard.visibleNodes(q, args)
	})
	if err != nil {
		return nil, err
	}

	var items []store.NodeRecord
	var nextCursor string
	err = s.withReadTx(ctx, "list nodes", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			rec, err := scanNodeRecord(rows)
			if err != nil {
				return err
			}
			items = append(items, *rec)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			nextCursor = encodeTimeIDCursor(last.Node.CreatedAt, last.Node.NodeID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.NodeRecord]{Items: items, NextCursor: nextCursor}, nil
}

func (s *Store) RenameNode(ctx context.Context, params store.RenameNodeParams) (*store.NodeRecord, error) {
	if params.NetworkID.IsZero() || params.NodeID.IsZero() || params.Name == "" {
		return nil, fmt.Errorf("%w: invalid node rename parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.NodeRecord
	err := s.withWriteTx(ctx, "rename node", func(tx *sql.Tx) error {
		rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
		if err != nil {
			return err
		}
		if rec.Node.State == store.NodeStateRemoved {
			return store.ErrInvalidTransition
		}
		var nameInUse int
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM nodes WHERE network_id = ? AND name = ? AND node_id <> ?)`,
			params.NetworkID[:], params.Name, params.NodeID[:],
		).Scan(&nameInUse); err != nil {
			return err
		}
		if nameInUse != 0 {
			return store.ErrConflict
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE nodes SET name = ?, updated_at = ? WHERE network_id = ? AND node_id = ?`,
			params.Name, params.NowUnix, params.NetworkID[:], params.NodeID[:],
		); err != nil {
			return err
		}
		if params.Name != rec.Node.Name {
			// Peers show the new name; it changes no access (ADR-209).
			if err := s.namesChanged(ctx, tx, params.NetworkID, store.ChangeKindNodeRenamed, params.NowUnix); err != nil {
				return err
			}
		}
		netID := params.NetworkID
		if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
			return err
		}
		updated, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

// maxEndpointBytes covers the longest numeric [ipv6]:port with room to spare.
const maxEndpointBytes = 64

func normalizeNumericEndpoint(endpoint string) (string, error) {
	if endpoint == "" {
		return "", nil
	}
	if len(endpoint) > maxEndpointBytes {
		return "", fmt.Errorf("%w: endpoint exceeds %d bytes", store.ErrInvalidInput, maxEndpointBytes)
	}
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil || !ap.IsValid() || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() || ap.Addr().Is4In6() {
		return "", fmt.Errorf("%w: endpoint must be a valid numeric ip:port", store.ErrInvalidInput)
	}
	return ap.String(), nil
}

func (s *Store) SetNodeEndpoint(ctx context.Context, params store.SetNodeEndpointParams) (*store.NodeRecord, error) {
	if params.NetworkID.IsZero() || params.NodeID.IsZero() {
		return nil, fmt.Errorf("%w: invalid node endpoint parameters", store.ErrInvalidInput)
	}
	normalizedEndpoint, err := normalizeNumericEndpoint(params.Endpoint)
	if err != nil {
		return nil, err
	}
	var epArg any
	if normalizedEndpoint != "" {
		epArg = normalizedEndpoint
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.NodeRecord
	err = s.withWriteTx(ctx, "set node endpoint", func(tx *sql.Tx) error {
		rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
		if err != nil {
			return err
		}
		if rec.Node.State == store.NodeStateRemoved {
			return store.ErrInvalidTransition
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE nodes SET endpoint = ?, updated_at = ? WHERE network_id = ? AND node_id = ?`,
			epArg, params.NowUnix, params.NetworkID[:], params.NodeID[:],
		); err != nil {
			return err
		}

		newRev, err := s.incrementPolicyRevision(ctx, tx, params.NetworkID, params.NowUnix)
		if err != nil {
			return err
		}
		netID := params.NetworkID
		nodeID := params.NodeID
		if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
			return err
		}
		if _, err := s.insertOutboxEvent(ctx, tx, params.NetworkID, newRev, &nodeID, "node.endpoint.updated", params.NowUnix); err != nil {
			return err
		}
		updated, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

// SetNodeDiscoKey registers a disco key once (ADR-173).
func (s *Store) SetNodeDiscoKey(ctx context.Context, params store.SetNodeDiscoKeyParams) (bool, error) {
	if params.NetworkID.IsZero() || params.NodeID.IsZero() || params.DiscoPubKey == ([32]byte{}) {
		return false, fmt.Errorf("%w: invalid disco key parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return false, err
	}

	changed := false
	err := s.withWriteTx(ctx, "set node disco key", func(tx *sql.Tx) error {
		rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
		if err != nil {
			return err
		}
		if rec.Node.State != store.NodeStateActive || !rec.ActiveKey.Usable(params.NowUnix) {
			return store.ErrInvalidTransition
		}
		if stored := rec.ActiveKey.DiscoPubKey; stored != nil {
			if *stored != params.DiscoPubKey {
				return store.ErrConflict
			}
			return nil
		}
		if err := requireUnusedDiscoKey(ctx, tx, params.NetworkID, params.NodeID, params.DiscoPubKey); err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE node_public_keys SET disco_pubkey = ? WHERE key_id = ? AND network_id = ? AND disco_pubkey IS NULL`,
			params.DiscoPubKey[:], rec.ActiveKey.KeyID[:], params.NetworkID[:],
		); err != nil {
			return err
		}

		// The revision must rise: agents refuse a peer whose disco key changes
		// under the same policy revision (ADR-174).
		newRev, err := s.incrementPolicyRevision(ctx, tx, params.NetworkID, params.NowUnix)
		if err != nil {
			return err
		}
		netID, nodeID := params.NetworkID, params.NodeID
		if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
			return err
		}
		if _, err := s.insertOutboxEvent(ctx, tx, params.NetworkID, newRev, &nodeID, store.AuditActionNodeDiscoKeySet, params.NowUnix); err != nil {
			return err
		}
		changed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

// requireUnusedDiscoKey refuses a key that another node of the network holds.
// Disco keys are public to peers, and agents refuse a netmap in which two peers
// share one, so a copied key could otherwise cut off every node that sees both
// (AB-06, AB-12). Removed nodes no longer reach any netmap.
func requireUnusedDiscoKey(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, key [32]byte) error {
	var used bool
	if err := tx.QueryRowContext(
		ctx,
		`SELECT EXISTS (
		   SELECT 1 FROM node_public_keys k
		   JOIN nodes n ON n.network_id = k.network_id AND n.node_id = k.node_id
		   WHERE k.network_id = ? AND k.disco_pubkey = ? AND k.node_id <> ? AND k.superseded_at IS NULL AND n.state <> 'removed')`,
		networkID[:], key[:], nodeID[:],
	).Scan(&used); err != nil {
		return err
	}
	if used {
		return store.ErrConflict
	}
	return nil
}

func (s *Store) TransitionNodeState(ctx context.Context, params store.TransitionNodeStateParams) (*store.NodeRecord, error) {
	if params.NetworkID.IsZero() || params.NodeID.IsZero() || !params.ToState.IsValid() {
		return nil, fmt.Errorf("%w: invalid node transition parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.NodeRecord
	err := s.withWriteTx(ctx, "transition node state", func(tx *sql.Tx) (err error) {
		out, err = s.transitionNodeTx(ctx, tx, params)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) transitionNodeTx(ctx context.Context, tx *sql.Tx, params store.TransitionNodeStateParams) (*store.NodeRecord, error) {
	rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
	if err != nil {
		return nil, err
	}
	if !isAllowedTransition(rec.Node.State, params.ToState, rec.ActiveKey.Usable(params.NowUnix)) {
		return nil, store.ErrInvalidTransition
	}

	var removedAt any
	switch params.ToState {
	case store.NodeStateRemoved:
		removedAt = params.NowUnix
		// A removed node must not keep a tag from being deleted.
		if _, err := tx.ExecContext(ctx, `DELETE FROM node_tags WHERE network_id = ? AND node_id = ?`,
			params.NetworkID[:], params.NodeID[:]); err != nil {
			return nil, err
		}
		if err := s.withdrawNodeRoutesTx(ctx, tx, params.NetworkID, params.NodeID, params.NowUnix); err != nil {
			return nil, err
		}
		if err := withdrawNodeExitsTx(ctx, tx, params.NetworkID, params.NodeID, params.NowUnix); err != nil {
			return nil, err
		}
	case store.NodeStateExpired:
		// A forced expiry must also hold where only the time of the key counts.
		if _, err := tx.ExecContext(ctx,
			`UPDATE node_public_keys SET expires_at = MIN(expires_at, ?) WHERE network_id = ? AND node_id = ? AND superseded_at IS NULL`,
			params.NowUnix, params.NetworkID[:], params.NodeID[:]); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE nodes SET state = ?, updated_at = ?, removed_at = COALESCE(removed_at, ?)
		 WHERE network_id = ? AND node_id = ?`,
		string(params.ToState), params.NowUnix, removedAt, params.NetworkID[:], params.NodeID[:],
	); err != nil {
		return nil, err
	}

	// ADR-136 / ADR-166: record a per-node cutoff in the same transaction as disable,
	// remove, or expire. Re-enabling leaves the entry in place; the cutoff makes newer tokens valid.
	if reason, ok := revocationReasonForNodeState(params.ToState); ok {
		if _, err := s.insertRelayRevocationTx(ctx, tx, params.NetworkID, params.NodeID, params.NowUnix, reason); err != nil {
			return nil, err
		}
	}
	if params.ToState == store.NodeStateActive {
		if err := checkPolicyCapacityTx(ctx, tx, params.NetworkID); err != nil {
			return nil, err
		}
	}
	return s.nodeChangedTx(ctx, tx, params.NetworkID, params.NodeID, "node.state."+string(params.ToState), params.NowUnix, params.Audit)
}

// nodeChangedTx completes a change that other nodes can see: a new revision, the
// audit event and the outbox row.
func (s *Store) nodeChangedTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, kind string, nowUnix int64, audit store.AuditInput) (*store.NodeRecord, error) {
	revision, err := s.incrementPolicyRevision(ctx, tx, networkID, nowUnix)
	if err != nil {
		return nil, err
	}
	if err := s.insertAuditEvent(ctx, tx, &networkID, addPolicyWarnings(ctx, tx, networkID, audit, nowUnix)); err != nil {
		return nil, err
	}
	if _, err := s.insertOutboxEvent(ctx, tx, networkID, revision, &nodeID, kind, nowUnix); err != nil {
		return nil, err
	}
	return getNodeRecordTx(ctx, tx, networkID, nodeID)
}

// isAllowedTransition is the state machine of ADR-032 and ADR-205. A login again
// is the only way out of expired and has its own operation.
func isAllowedTransition(from, to store.NodeState, keyUsable bool) bool {
	switch from {
	case store.NodeStateActive:
		return to == store.NodeStateDisabled || to == store.NodeStateExpired || to == store.NodeStateRemoved
	case store.NodeStateDisabled:
		return to == store.NodeStateExpired || to == store.NodeStateRemoved || (to == store.NodeStateActive && keyUsable)
	case store.NodeStateExpired:
		return to == store.NodeStateRemoved
	default:
		return false
	}
}

// nodeRecordQuery reads what scanNodeRecord expects.
const nodeRecordQuery = `SELECT n.node_id, n.network_id, n.machine_pubkey, n.state, n.name, n.endpoint, n.created_at, n.updated_at, n.removed_at,
	       n.owner_user_id, (SELECT group_concat(hex(t.tag_id), '') FROM node_tags t WHERE t.network_id = n.network_id AND t.node_id = n.node_id),
	       k.key_id, k.node_pubkey, k.disco_pubkey, k.created_at, k.expires_at, k.superseded_at,
	       a.allocation_id, a.ipv4, a.ipv6, a.allocated_at
	FROM nodes n
	JOIN node_public_keys k ON k.network_id = n.network_id AND k.node_id = n.node_id AND k.superseded_at IS NULL
	JOIN address_allocations a ON a.network_id = n.network_id AND a.node_id = n.node_id`

func getNodeRecordTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID) (*store.NodeRecord, error) {
	return scanNodeRecord(tx.QueryRowContext(
		ctx,
		nodeRecordQuery+` WHERE n.network_id = ? AND n.node_id = ?`,
		networkID[:], nodeID[:],
	))
}

func scanNodeRecord(r rowScanner) (*store.NodeRecord, error) {
	var nodeIDB, netIDB, machineB, ownerB, keyIDB, nodePubB, discoB, allocIDB, ip4B, ip6B []byte
	var stateStr string
	var endpoint, tags sql.NullString
	var removedAt, supersededAt sql.NullInt64
	var rec store.NodeRecord
	if err := r.Scan(
		&nodeIDB, &netIDB, &machineB, &stateStr, &rec.Node.Name, &endpoint, &rec.Node.CreatedAt, &rec.Node.UpdatedAt, &removedAt,
		&ownerB, &tags,
		&keyIDB, &nodePubB, &discoB, &rec.ActiveKey.CreatedAt, &rec.ActiveKey.ExpiresAt, &supersededAt,
		&allocIDB, &ip4B, &ip6B, &rec.Allocation.AllocatedAt,
	); err != nil {
		return nil, err
	}
	if endpoint.Valid {
		rec.Node.Endpoint = endpoint.String
	}
	var err error
	if rec.Node.NodeID, err = bytesToID(nodeIDB); err != nil {
		return nil, err
	}
	if rec.Node.NetworkID, err = bytesToID(netIDB); err != nil {
		return nil, err
	}
	if rec.Node.MachinePubKey, err = bytesTo32(machineB); err != nil {
		return nil, err
	}
	rec.Node.State = store.NodeState(stateStr)
	if !rec.Node.State.IsValid() {
		return nil, store.ErrStorage
	}
	if removedAt.Valid {
		v := removedAt.Int64
		rec.Node.RemovedAt = &v
	}
	if ownerB != nil {
		owner, err := bytesToID(ownerB)
		if err != nil {
			return nil, err
		}
		rec.Node.OwnerUserID = &owner
	}
	if rec.TagIDs, err = parseTagIDs(tags.String); err != nil {
		return nil, err
	}

	if rec.ActiveKey.KeyID, err = bytesToID(keyIDB); err != nil {
		return nil, err
	}
	rec.ActiveKey.NetworkID = rec.Node.NetworkID
	rec.ActiveKey.NodeID = rec.Node.NodeID
	if rec.ActiveKey.NodePubKey, err = bytesTo32(nodePubB); err != nil {
		return nil, err
	}
	if len(discoB) > 0 {
		d, err := bytesTo32(discoB)
		if err != nil {
			return nil, err
		}
		rec.ActiveKey.DiscoPubKey = &d
	}
	if supersededAt.Valid {
		v := supersededAt.Int64
		rec.ActiveKey.SupersededAt = &v
	}

	if rec.Allocation.AllocationID, err = bytesToID(allocIDB); err != nil {
		return nil, err
	}
	rec.Allocation.NetworkID = rec.Node.NetworkID
	rec.Allocation.NodeID = rec.Node.NodeID
	if rec.Allocation.IPv4, err = bytesTo4(ip4B); err != nil {
		return nil, err
	}
	if rec.Allocation.IPv6, err = bytesTo16(ip6B); err != nil {
		return nil, err
	}
	return &rec, nil
}
