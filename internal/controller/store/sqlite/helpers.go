package sqlite

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (s *Store) checkFault(step string) error {
	s.faultMu.Lock()
	active := s.faultStep
	s.faultMu.Unlock()
	if active != "" && active == step {
		return fmt.Errorf("injected test fault at %s: %w", step, store.ErrStorage)
	}
	return nil
}

func (s *Store) insertAuditEvent(ctx context.Context, tx *sql.Tx, networkID *store.ID, in store.AuditInput) error {
	if err := in.Validate(); err != nil {
		return err
	}
	if err := s.checkFault("audit_insert"); err != nil {
		return err
	}
	eventID, err := store.NewID()
	if err != nil {
		return err
	}
	// Every change of a token request names the token, also the ones that the
	// store writes itself (ADR-213).
	if s.guard != nil && s.guard.access.Token != nil {
		if in, err = withMetadata(in, map[string]any{store.AuditKeyTokenID: s.guard.access.Token.ID.String()}); err != nil {
			return err
		}
	}
	meta := in.MetadataJSON
	if meta == "" {
		meta = "{}"
	}
	var netBytes []byte
	if networkID != nil && !networkID.IsZero() {
		netBytes = networkID[:]
	}
	var targetBytes []byte
	if in.TargetID != nil && !in.TargetID.IsZero() {
		targetBytes = in.TargetID[:]
	}
	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO audit_events (event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		eventID[:], netBytes, in.Actor, in.Action, in.TargetType, targetBytes, in.Outcome, meta, in.OccurredAt,
	)
	return err
}

func (s *Store) incrementPolicyRevision(ctx context.Context, tx *sql.Tx, networkID store.ID, nowUnix int64) (uint64, error) {
	if err := s.checkFault("revision_bump"); err != nil {
		return 0, err
	}
	var current int64
	if err := tx.QueryRowContext(
		ctx,
		`SELECT policy_revision FROM networks WHERE network_id = ?`,
		networkID[:],
	).Scan(&current); err != nil {
		return 0, err
	}
	if current < 0 || uint64(current) >= store.MaxSignedRevision {
		return 0, store.ErrRevisionExhausted
	}
	res, err := tx.ExecContext(
		ctx,
		`UPDATE networks SET policy_revision = policy_revision + 1, updated_at = ? WHERE network_id = ? AND policy_revision = ?`,
		nowUnix, networkID[:], current,
	)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, store.ErrConflict
	}
	return uint64(current + 1), nil
}

func (s *Store) insertOutboxEvent(
	ctx context.Context,
	tx *sql.Tx,
	networkID store.ID,
	policyRevision uint64,
	scopeNodeID *store.ID,
	changeKind string,
	committedAt int64,
) (int64, error) {
	if err := s.checkFault("outbox_insert"); err != nil {
		return 0, err
	}
	if policyRevision > store.MaxSignedRevision {
		return 0, store.ErrRevisionExhausted
	}
	var seq int64
	err := tx.QueryRowContext(ctx, `SELECT seq FROM sqlite_sequence WHERE name = 'netmap_outbox'`).Scan(&seq)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if err == nil && seq == math.MaxInt64 {
		return 0, store.ErrOutboxExhausted
	}

	var scopeBytes []byte
	if scopeNodeID != nil && !scopeNodeID.IsZero() {
		scopeBytes = scopeNodeID[:]
	}
	res, err := tx.ExecContext(
		ctx,
		`INSERT INTO netmap_outbox (network_id, policy_revision, scope_node_id, change_kind, committed_at)
		 VALUES (?, ?, ?, ?, ?)`,
		networkID[:], int64(policyRevision), scopeBytes, changeKind, committedAt,
	)
	if err != nil {
		return 0, err
	}
	commitPos, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if commitPos <= 0 {
		return 0, store.ErrStorage
	}
	return commitPos, nil
}

func encodeTimeIDCursor(ts int64, id store.ID) string {
	raw := strconv.FormatInt(ts, 10) + ":" + id.String()
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeTimeIDCursor(cursor string) (int64, store.ID, error) {
	// P1-01/ADR-062: an issued cursor contains at most 20 signed decimal
	// timestamp bytes, a colon and a canonical UUID; bound allocation first.
	if len(cursor) > base64.RawURLEncoding.EncodedLen(20+1+store.CanonicalIDLength) {
		return 0, store.ID{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, store.ID{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	tsStr, idStr, ok := strings.Cut(string(raw), ":")
	if !ok {
		return 0, store.ID{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return 0, store.ID{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	id, err := store.ParseID(idStr)
	if err != nil {
		return 0, store.ID{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	// ADR-062/AB-04: reject alternate base64 and timestamp spellings rather than normalize them.
	if encodeTimeIDCursor(ts, id) != cursor {
		return 0, store.ID{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	return ts, id, nil
}

func bytesToID(b []byte) (store.ID, error) {
	if len(b) != 16 {
		return store.ID{}, store.ErrStorage
	}
	var id store.ID
	copy(id[:], b)
	return id, nil
}

func bytesTo32(b []byte) ([32]byte, error) {
	if len(b) != 32 {
		return [32]byte{}, store.ErrStorage
	}
	var out [32]byte
	copy(out[:], b)
	return out, nil
}

func bytesTo4(b []byte) ([4]byte, error) {
	if len(b) != 4 {
		return [4]byte{}, store.ErrStorage
	}
	var out [4]byte
	copy(out[:], b)
	return out, nil
}

func bytesTo16(b []byte) ([16]byte, error) {
	if len(b) != 16 {
		return [16]byte{}, store.ErrStorage
	}
	var out [16]byte
	copy(out[:], b)
	return out, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
