package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
)

// keyTagIDs is the last column that scanPreAuthCredential expects.
const keyTagIDs = `(SELECT group_concat(hex(t.tag_id), '') FROM preauth_credential_tags t
	WHERE t.network_id = preauth_credentials.network_id AND t.credential_id = preauth_credentials.credential_id)`

// parseTagIDs reads IDs that a query joined as hexadecimal text, and sorts them.
func parseTagIDs(joined string) ([]store.ID, error) {
	raw, err := hex.DecodeString(joined)
	if err != nil || len(raw)%len(store.ID{}) != 0 {
		return nil, store.ErrStorage
	}
	var out []store.ID
	for part := range slices.Chunk(raw, len(store.ID{})) {
		out = append(out, store.ID(part))
	}
	slices.SortFunc(out, func(a, b store.ID) int { return bytes.Compare(a[:], b[:]) })
	return out, nil
}

func networkTagIDsTx(ctx context.Context, tx *sql.Tx, networkID store.ID) (map[store.ID]bool, error) {
	var joined sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT group_concat(hex(tag_id), '') FROM tags WHERE network_id = ?`, networkID[:]).Scan(&joined); err != nil {
		return nil, err
	}
	ids, err := parseTagIDs(joined.String)
	if err != nil {
		return nil, err
	}
	out := make(map[store.ID]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// knownTagsTx returns the tags sorted and without repetition. All must belong to
// the network (AB-15).
func knownTagsTx(ctx context.Context, tx *sql.Tx, networkID store.ID, ids []store.ID) ([]store.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out := slices.Clone(ids)
	slices.SortFunc(out, func(a, b store.ID) int { return bytes.Compare(a[:], b[:]) })
	out = slices.Compact(out)
	if len(out) > store.MaxTagsPerNode {
		return nil, fmt.Errorf("%w: too many tags", store.ErrInvalidInput)
	}
	known, err := networkTagIDsTx(ctx, tx, networkID)
	if err != nil {
		return nil, err
	}
	for _, id := range out {
		if !known[id] {
			return nil, store.ErrUnknownTag
		}
	}
	return out, nil
}

func addNodeTagsTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, ids []store.ID) error {
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `INSERT INTO node_tags (network_id, node_id, tag_id) VALUES (?, ?, ?)`,
			networkID[:], nodeID[:], id[:]); err != nil {
			return err
		}
	}
	return nil
}

const tagColumns = `tag_id, network_id, name, created_at, updated_at`

func scanTag(r rowScanner) (*store.NodeTag, error) {
	var idB, netB []byte
	var t store.NodeTag
	err := r.Scan(&idB, &netB, &t.Name, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if t.TagID, err = bytesToID(idB); err != nil {
		return nil, err
	}
	if t.NetworkID, err = bytesToID(netB); err != nil {
		return nil, err
	}
	return &t, nil
}

func getTagTx(ctx context.Context, tx *sql.Tx, networkID, tagID store.ID) (*store.NodeTag, error) {
	return scanTag(tx.QueryRowContext(ctx, `SELECT `+tagColumns+` FROM tags WHERE network_id = ? AND tag_id = ?`, networkID[:], tagID[:]))
}

// changeTag runs one change of the tag list with its audit event.
func (s *Store) changeTag(ctx context.Context, op string, networkID, tagID store.ID, audit store.AuditInput, change func(tx *sql.Tx) error) error {
	if networkID.IsZero() || tagID.IsZero() {
		return fmt.Errorf("%w: network_id and tag_id are required", store.ErrInvalidInput)
	}
	if err := audit.Validate(); err != nil {
		return err
	}
	return s.withWriteTx(ctx, op, func(tx *sql.Tx) error {
		if err := change(tx); err != nil {
			return err
		}
		return s.insertAuditEvent(ctx, tx, &networkID, audit)
	})
}

// CreateTag adds a tag to a network.
func (s *Store) CreateTag(ctx context.Context, params store.CreateTagParams) (*store.NodeTag, error) {
	if err := store.ValidateTagName(params.Name); err != nil {
		return nil, err
	}
	var out *store.NodeTag
	err := s.changeTag(ctx, "create tag", params.NetworkID, params.TagID, params.Audit, func(tx *sql.Tx) error {
		if _, err := getNetworkTx(ctx, tx, params.NetworkID); err != nil {
			return err
		}
		known, err := networkTagIDsTx(ctx, tx, params.NetworkID)
		if err != nil {
			return err
		}
		if len(known) >= store.MaxTagsPerNetwork {
			return store.ErrTagLimit
		}
		if err := requireFreeTagName(ctx, tx, params.NetworkID, params.TagID, params.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tags (`+tagColumns+`) VALUES (?, ?, ?, ?, ?)`,
			params.TagID[:], params.NetworkID[:], params.Name, params.NowUnix, params.NowUnix); err != nil {
			return err
		}
		out, err = getTagTx(ctx, tx, params.NetworkID, params.TagID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func requireFreeTagName(ctx context.Context, tx *sql.Tx, networkID, tagID store.ID, name string) error {
	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tags WHERE network_id = ? AND name = ? AND tag_id <> ?)`,
		networkID[:], name, tagID[:]).Scan(&used); err != nil {
		return err
	}
	if used {
		return store.ErrConflict
	}
	return nil
}

// RenameTag changes no rule, because policies name the ID.
func (s *Store) RenameTag(ctx context.Context, params store.RenameTagParams) (*store.NodeTag, error) {
	if err := store.ValidateTagName(params.Name); err != nil {
		return nil, err
	}
	var out *store.NodeTag
	err := s.changeTag(ctx, "rename tag", params.NetworkID, params.TagID, params.Audit, func(tx *sql.Tx) error {
		if _, err := getTagTx(ctx, tx, params.NetworkID, params.TagID); err != nil {
			return err
		}
		if err := requireFreeTagName(ctx, tx, params.NetworkID, params.TagID, params.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tags SET name = ?, updated_at = ? WHERE network_id = ? AND tag_id = ?`,
			params.Name, params.NowUnix, params.NetworkID[:], params.TagID[:]); err != nil {
			return err
		}
		var err error
		out, err = getTagTx(ctx, tx, params.NetworkID, params.TagID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteTag refuses a tag that something still carries. Taking it away silently
// would turn a restricted pre-auth key into an unrestricted one (ADR-205).
func (s *Store) DeleteTag(ctx context.Context, params store.DeleteTagParams) error {
	return s.changeTag(ctx, "delete tag", params.NetworkID, params.TagID, params.Audit, func(tx *sql.Tx) error {
		if _, err := getTagTx(ctx, tx, params.NetworkID, params.TagID); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM node_tags WHERE network_id = ? AND tag_id = ?)
			     OR EXISTS(SELECT 1 FROM preauth_credential_tags t
			               JOIN preauth_credentials c ON c.network_id = t.network_id AND c.credential_id = t.credential_id
			               WHERE t.network_id = ? AND t.tag_id = ? AND c.revoked_at IS NULL AND c.expires_at > ?
			                 AND (c.reusable = 1 OR c.consumed_at IS NULL))`,
			params.NetworkID[:], params.TagID[:], params.NetworkID[:], params.TagID[:], params.NowUnix).Scan(&used); err != nil {
			return err
		}
		if used {
			return store.ErrTagInUse
		}
		// Only keys that nobody can use any more are left.
		if _, err := tx.ExecContext(ctx, `DELETE FROM preauth_credential_tags WHERE network_id = ? AND tag_id = ?`,
			params.NetworkID[:], params.TagID[:]); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM tags WHERE network_id = ? AND tag_id = ?`, params.NetworkID[:], params.TagID[:])
		return err
	})
}

// GetTag reads one tag.
func (s *Store) GetTag(ctx context.Context, networkID, tagID store.ID) (*store.NodeTag, error) {
	var out *store.NodeTag
	err := s.withReadTx(ctx, "get tag", func(tx *sql.Tx) (err error) {
		out, err = getTagTx(ctx, tx, networkID, tagID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListTags returns the tags of a network by name.
func (s *Store) ListTags(ctx context.Context, networkID store.ID) ([]store.NodeTag, error) {
	var out []store.NodeTag
	err := s.withReadTx(ctx, "list tags", func(tx *sql.Tx) error {
		if _, err := getNetworkTx(ctx, tx, networkID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+tagColumns+` FROM tags WHERE network_id = ? ORDER BY name LIMIT ?`,
			networkID[:], store.MaxTagsPerNetwork)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			t, err := scanTag(rows)
			if err != nil {
				return err
			}
			out = append(out, *t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetNodeTags replaces the tags of a node. The same tags again change nothing.
func (s *Store) SetNodeTags(ctx context.Context, params store.SetNodeTagsParams) (*store.NodeRecord, error) {
	if params.NetworkID.IsZero() || params.NodeID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and node_id are required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}
	var out *store.NodeRecord
	err := s.withWriteTx(ctx, "set node tags", func(tx *sql.Tx) error {
		rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
		if err != nil {
			return err
		}
		if rec.Node.State == store.NodeStateRemoved {
			return store.ErrInvalidTransition
		}
		ids, err := knownTagsTx(ctx, tx, params.NetworkID, params.TagIDs)
		if err != nil {
			return err
		}
		if slices.Equal(ids, rec.TagIDs) {
			out = rec
			return nil
		}
		// The owner goes first: a node with both would be refused by the triggers.
		clearsOwner := len(ids) > 0 && rec.Node.OwnerUserID != nil
		if clearsOwner {
			if _, err := tx.ExecContext(ctx, `UPDATE nodes SET owner_user_id = NULL WHERE network_id = ? AND node_id = ?`,
				params.NetworkID[:], params.NodeID[:]); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM node_tags WHERE network_id = ? AND node_id = ?`,
			params.NetworkID[:], params.NodeID[:]); err != nil {
			return err
		}
		if err := s.checkFault("node_tags"); err != nil {
			return err
		}
		if err := addNodeTagsTx(ctx, tx, params.NetworkID, params.NodeID, ids); err != nil {
			return err
		}
		if err := touchNodeTx(ctx, tx, params.NetworkID, params.NodeID, params.NowUnix); err != nil {
			return err
		}
		names := make([]string, 0, len(ids))
		for _, id := range ids {
			names = append(names, id.String())
		}
		audit, err := withMetadata(params.Audit, map[string]any{"tagIds": names, "previousOwnerCleared": clearsOwner})
		if err != nil {
			return err
		}
		out, err = s.nodeChangedTx(ctx, tx, params.NetworkID, params.NodeID, store.NodeTagsChangeKind, params.NowUnix, audit)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetNodeOwner gives a node its first owner.
func (s *Store) SetNodeOwner(ctx context.Context, params store.SetNodeOwnerParams) (*store.NodeRecord, error) {
	if params.NetworkID.IsZero() || params.NodeID.IsZero() || params.UserID.IsZero() {
		return nil, fmt.Errorf("%w: network_id, node_id and user_id are required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}
	var out *store.NodeRecord
	err := s.withWriteTx(ctx, "set node owner", func(tx *sql.Tx) error {
		rec, err := getNodeRecordTx(ctx, tx, params.NetworkID, params.NodeID)
		if err != nil {
			return err
		}
		switch {
		case rec.Node.State == store.NodeStateRemoved:
			return store.ErrInvalidTransition
		case len(rec.TagIDs) > 0:
			return store.ErrNodeTagged
		case rec.Node.OwnerUserID != nil:
			return store.ErrConflict
		}
		u, err := getUserTx(ctx, tx, params.UserID)
		if err != nil {
			return err
		}
		if u.State != store.UserStateActive {
			return store.ErrInvalidInput
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET owner_user_id = ? WHERE network_id = ? AND node_id = ?`,
			params.UserID[:], params.NetworkID[:], params.NodeID[:]); err != nil {
			return err
		}
		if err := touchNodeTx(ctx, tx, params.NetworkID, params.NodeID, params.NowUnix); err != nil {
			return err
		}
		audit, err := withMetadata(params.Audit, map[string]any{"ownerUserId": params.UserID.String()})
		if err != nil {
			return err
		}
		out, err = s.nodeChangedTx(ctx, tx, params.NetworkID, params.NodeID, store.NodeOwnerChangeKind, params.NowUnix, audit)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func touchNodeTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, nowUnix int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE nodes SET updated_at = ? WHERE network_id = ? AND node_id = ?`, nowUnix, networkID[:], nodeID[:])
	return err
}

// withMetadata adds facts that only the transaction knows to an audit event.
func withMetadata(in store.AuditInput, add map[string]any) (store.AuditInput, error) {
	meta := map[string]any{}
	if in.MetadataJSON != "" {
		if err := json.Unmarshal([]byte(in.MetadataJSON), &meta); err != nil || meta == nil {
			return in, fmt.Errorf("%w: audit metadata must be an object", store.ErrInvalidInput)
		}
	}
	for k, v := range add {
		meta[k] = v
	}
	body, err := json.Marshal(meta)
	if err != nil {
		return in, store.ErrStorage
	}
	in.MetadataJSON = string(body)
	return in, nil
}

type nodeRef struct{ networkID, nodeID store.ID }

func queryNodeRefs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]nodeRef, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []nodeRef
	for rows.Next() {
		var netB, idB []byte
		if err := rows.Scan(&netB, &idB); err != nil {
			return nil, err
		}
		var r nodeRef
		if r.networkID, err = bytesToID(netB); err != nil {
			return nil, err
		}
		if r.nodeID, err = bytesToID(idB); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// releaseNodesTx disables the nodes of an account that is being deleted and
// takes the owner away from all of them (ADR-205).
func (s *Store) releaseNodesTx(ctx context.Context, tx *sql.Tx, userID store.ID, nowUnix int64, audit store.AuditInput) error {
	active, err := queryNodeRefs(ctx, tx,
		`SELECT network_id, node_id FROM nodes WHERE owner_user_id = ? AND state = 'active' ORDER BY network_id, node_id`, userID[:])
	if err != nil {
		return err
	}
	for _, n := range active {
		if _, err := s.transitionNodeTx(ctx, tx, store.TransitionNodeStateParams{
			NetworkID: n.networkID, NodeID: n.nodeID, ToState: store.NodeStateDisabled, NowUnix: nowUnix,
			Audit: store.AuditInput{
				Actor: audit.Actor, Action: store.AuditActionNodeDisable, TargetType: "node", TargetID: &n.nodeID,
				Outcome: "success", MetadataJSON: `{"reason":"ownerDeleted"}`, OccurredAt: audit.OccurredAt,
			},
		}); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE nodes SET owner_user_id = NULL WHERE owner_user_id = ?`, userID[:])
	return err
}

// ownerAccessChangedTx raises the revision of networks where a policy may now
// match the nodes of the account differently. Agents refuse other content under
// the same revision (ADR-203). A nil network means all networks.
func (s *Store) ownerAccessChangedTx(ctx context.Context, tx *sql.Tx, userID store.ID, networkID *store.ID, nowUnix int64) error {
	var only []byte
	if networkID != nil {
		only = networkID[:]
	}
	// One node stands for its network here.
	refs, err := queryNodeRefs(ctx, tx,
		`SELECT n.network_id, MIN(n.node_id) FROM nodes n JOIN networks w ON w.network_id = n.network_id
		 WHERE n.owner_user_id = ? AND n.state = 'active' AND w.policy_document_id IS NOT NULL AND (? IS NULL OR n.network_id = ?)
		 GROUP BY n.network_id`, userID[:], only, only)
	if err != nil {
		return err
	}
	for _, r := range refs {
		revision, err := s.incrementPolicyRevision(ctx, tx, r.networkID, nowUnix)
		if err != nil {
			return err
		}
		if _, err := s.insertOutboxEvent(ctx, tx, r.networkID, revision, nil, store.NodeOwnerChangeKind, nowUnix); err != nil {
			return err
		}
	}
	return nil
}

// ExpireNodes marks nodes whose key is no longer usable. The time of the key
// already ends their use everywhere; the state makes it visible and lasting, so
// a clock that goes back cannot revive them. A disabled node stays disabled: an
// expired one may log in again, and time must not undo a disable (ADR-206).
func (s *Store) ExpireNodes(ctx context.Context, nowUnix int64, limit int) (int64, error) {
	if limit <= 0 || limit > store.MaxMaintenanceBatchRows {
		limit = store.MaxMaintenanceBatchRows
	}
	var due []nodeRef
	err := s.withReadTx(ctx, "find expired nodes", func(tx *sql.Tx) (err error) {
		due, err = queryNodeRefs(ctx, tx,
			`SELECT n.network_id, n.node_id FROM nodes n
			 JOIN node_public_keys k ON k.network_id = n.network_id AND k.node_id = n.node_id AND k.superseded_at IS NULL
			 WHERE n.state = 'active' AND k.expires_at - ? <= ?
			 ORDER BY k.expires_at, n.node_id LIMIT ?`, store.KeyExpiryMarginSeconds, nowUnix, limit)
		return err
	})
	if err != nil {
		return 0, err
	}
	var done int64
	for _, n := range due {
		err := s.withWriteTx(ctx, "expire node", func(tx *sql.Tx) error {
			rec, err := getNodeRecordTx(ctx, tx, n.networkID, n.nodeID)
			if err != nil {
				return err
			}
			if rec.Node.State != store.NodeStateActive || rec.ActiveKey.Usable(nowUnix) {
				return store.ErrInvalidTransition // The node changed in between.
			}
			_, err = s.transitionNodeTx(ctx, tx, store.TransitionNodeStateParams{
				NetworkID: n.networkID, NodeID: n.nodeID, ToState: store.NodeStateExpired, NowUnix: nowUnix,
				Audit: store.AuditInput{
					Actor: store.AuditActorKeyExpiry, Action: store.AuditActionNodeExpire, TargetType: "node",
					TargetID: &n.nodeID, Outcome: "success", OccurredAt: nowUnix,
				},
			})
			return err
		})
		if errors.Is(err, store.ErrInvalidTransition) || errors.Is(err, store.ErrNotFound) {
			continue // Someone else changed the node since the search.
		}
		if err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}
