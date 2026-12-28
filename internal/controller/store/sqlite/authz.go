package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// guard checks one API request inside each transaction that it starts. A nil
// guard belongs to the controller itself and to the host commands.
type guard struct {
	access store.Access
	now    func() time.Time
}

// Authorized returns a view whose transactions all start with the access check.
// A guard cannot be removed or replaced by calling Authorized on the view again.
func (s *Store) Authorized(access store.Access, now func() time.Time) store.Repository {
	if s.guard != nil {
		return &Store{shared: s.shared, guard: &guard{}}
	}
	return &Store{shared: s.shared, guard: &guard{access: access, now: now}}
}

// check returns the user of the session when the request is allowed.
func (g *guard) check(ctx context.Context, tx *sql.Tx) (store.ID, error) {
	if g == nil {
		return store.ID{}, nil
	}
	a := g.access
	if g.now == nil || !a.Permission.IsValid() {
		return store.ID{}, store.ErrForbidden
	}
	p, err := g.principal(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound) {
		return store.ID{}, store.ErrUnauthenticated
	}
	if err != nil {
		return store.ID{}, err
	}
	if a.BindingID != nil {
		return p.User.UserID, checkBindingRemoval(ctx, tx, p, *a.BindingID)
	}
	if err := checkObject(ctx, tx, p, a); err != nil {
		return store.ID{}, err
	}
	return p.User.UserID, checkGrants(ctx, tx, p, a)
}

func (g *guard) principal(ctx context.Context, tx *sql.Tx) (p *store.Principal, err error) {
	if t := g.access.Token; t != nil {
		_, p, err = authenticateAPITokenTx(ctx, tx, t.Hash, g.now().Unix())
	} else {
		_, p, err = authenticateSessionTx(ctx, tx, g.access.SessionHash, g.now().Unix())
	}
	return p, err
}

// beforeWrite also looks for an earlier request with the same key and compares
// the expected tag. Both come after the access check, so neither tells an
// outsider anything (ADR-198).
func (g *guard) beforeWrite(ctx context.Context, tx *sql.Tx) (store.ID, error) {
	userID, err := g.check(ctx, tx)
	if err != nil || g == nil {
		return userID, err
	}
	if r := g.access.Replay; r != nil {
		var body, target []byte
		err := tx.QueryRowContext(ctx,
			`SELECT body_digest, target_id FROM management_replays
			 WHERE user_id = ? AND route_digest = ? AND key_digest = ? AND expires_at > ?`,
			userID[:], r.Route[:], r.Key[:], g.now().Unix()).Scan(&body, &target)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return userID, err
		case string(body) != string(r.Body[:]):
			return userID, store.ErrReplayMismatch
		default:
			id, err := bytesToID(target)
			if err != nil {
				return userID, err
			}
			return userID, &store.ReplayedError{TargetID: id}
		}
	}
	return userID, g.checkTag(ctx, tx)
}

func (g *guard) checkTag(ctx context.Context, tx *sql.Tx) error {
	a := g.access
	if a.IfMatch == nil {
		return nil
	}
	var current store.Tag
	switch {
	case a.DNS && a.NetworkID == nil:
		d, err := getDNSSettingsTx(ctx, tx)
		if err != nil {
			return err
		}
		current = d.Tag()
	case a.DNS:
		d, err := getNetworkDNSTx(ctx, tx, *a.NetworkID)
		if err != nil {
			return err
		}
		current = d.Tag()
	case a.BindingID != nil:
		b, err := getBindingTx(ctx, tx, *a.BindingID)
		if err != nil {
			return err
		}
		current = b.Tag()
	case a.RelayID != nil:
		r, err := getRelayTx(ctx, tx, *a.RelayID)
		if err != nil {
			return err
		}
		if r.RemovedAt != nil {
			return store.ErrNotFound
		}
		current = r.Tag()
	case a.UserID != nil:
		u, err := getUserTx(ctx, tx, *a.UserID)
		if err != nil {
			return err
		}
		current = u.Tag()
	case a.TagID != nil && a.NetworkID != nil:
		t, err := getTagTx(ctx, tx, *a.NetworkID, *a.TagID)
		if err != nil {
			return err
		}
		current = t.Tag()
	case a.NetworkID != nil:
		n, err := getNetworkTx(ctx, tx, *a.NetworkID)
		if err != nil {
			return err
		}
		current = n.Tag()
		if a.Policy {
			current = store.PolicyTag(n.NetworkID, n.PolicyRevision)
		}
	default:
		return store.ErrPrecondition
	}
	if current != *a.IfMatch {
		return store.ErrPrecondition
	}
	return nil
}

// afterWrite records the idempotency key in the transaction of the change.
func (g *guard) afterWrite(ctx context.Context, tx *sql.Tx, userID store.ID) error {
	if g == nil || g.access.Replay == nil {
		return nil
	}
	r, now := g.access.Replay, g.now().Unix()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM management_replays WHERE user_id = ? AND expires_at > ?`,
		userID[:], now).Scan(&n); err != nil {
		return err
	}
	if n >= store.MaxReplaysPerUser {
		return store.ErrReplayCapacity
	}
	// Only an expired record can be in the way here.
	_, err := tx.ExecContext(ctx,
		`INSERT OR REPLACE INTO management_replays (user_id, route_digest, key_digest, body_digest, target_id, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		userID[:], r.Route[:], r.Key[:], r.Body[:], r.TargetID[:], now+store.ReplayLifetimeSeconds)
	return err
}

// PruneReplays deletes expired idempotency records.
func (s *Store) PruneReplays(ctx context.Context, nowUnix int64, limit int) (int64, error) {
	var n int64
	err := s.withWriteTx(ctx, "prune idempotency records", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM management_replays WHERE rowid IN (SELECT rowid FROM management_replays WHERE expires_at <= ? LIMIT ?)`,
			nowUnix, limit)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// visible limits a list to rows that the caller of the view may see. column
// compares the network of a role with the row. The query reads the roles of the
// session itself, so a list without this limit cannot be asked for by mistake.
func (g *guard) visible(query string, args []any, column string, members bool) (string, []any) {
	if g == nil {
		return query, args
	}
	roles := `'network-admin', 'network-auditor'`
	if members {
		roles += `, 'member'`
	}
	from, hash := g.roles(column)
	return query + from + ` AND (g.role = 'owner' OR (g.role IN (` + roles + `) AND g.network_id ` + column + `)))`, append(args, hash)
}

// roles opens a condition on the roles g that the credential of the request can
// use. The caller adds its own condition and the closing parenthesis. column
// compares a network with the row, so that a token which is limited to one
// network finds no rows of others, also when an owner made it (AB-16).
func (g *guard) roles(column string) (string, []byte) {
	if t := g.access.Token; t != nil {
		return ` AND EXISTS(SELECT 1 FROM api_tokens gs JOIN api_token_bindings gb ON gb.token_id = gs.token_id
			JOIN role_bindings g ON g.binding_id = gb.binding_id
			WHERE gs.token_hash = ? AND (gs.network_id IS NULL OR gs.network_id ` + column + `)`, t.Hash[:]
	}
	return ` AND EXISTS(SELECT 1 FROM role_bindings g JOIN sessions gs ON gs.user_id = g.user_id WHERE gs.token_hash = ?`,
		g.access.SessionHash[:]
}

// visibleNodes limits a query over nodes n to those that the caller may see: all
// of them for staff, and the own ones for a member.
func (g *guard) visibleNodes(query string, args []any) (string, []any) {
	if g == nil {
		return query, args
	}
	from, hash := g.roles(`= n.network_id`)
	return query + from + ` AND (g.role = 'owner' OR (g.network_id = n.network_id
			AND (g.role IN ('network-admin', 'network-auditor') OR (g.role = 'member' AND n.owner_user_id = g.user_id)))))`,
		append(args, hash)
}

// ownerOr shows rows that fail the condition only to an owner.
func (g *guard) ownerOr(query string, args []any, condition string) (string, []any) {
	if g == nil {
		return query, args
	}
	// These rows belong to no network, so a token with a network gets no exception.
	from, hash := g.roles(`IS NULL`)
	return query + ` AND (` + condition + ` OR (TRUE` + from + ` AND g.role = 'owner')))`, append(args, hash)
}

// checkObject answers ErrNotFound before ErrForbidden for an object that the
// caller cannot see, so an answer never shows that a hidden object exists.
func checkObject(ctx context.Context, tx *sql.Tx, p *store.Principal, a store.Access) error {
	if a.NetworkID == nil {
		allowed := p.Can(a.Permission, nil, false) || (a.AnyNetwork && p.CanAnywhere(a.Permission))
		if !allowed || a.NodeID != nil {
			return store.ErrForbidden
		}
		if a.UserID != nil && len(a.Grants) == 0 {
			return checkUserVisible(ctx, tx, p, *a.UserID)
		}
		return nil
	}
	if !p.CanSeeNetwork(*a.NetworkID) {
		return store.ErrNotFound
	}
	if err := requireRow(ctx, tx, `SELECT EXISTS(SELECT 1 FROM networks WHERE network_id = ?)`, a.NetworkID[:]); err != nil {
		return err
	}
	if a.NodeID == nil && a.Permission == store.PermNodeRead {
		// Every role may list nodes. visible leaves out those of others.
		if !p.InScope(a.Permission, a.NetworkID) {
			return store.ErrForbidden
		}
		return nil
	}
	own := false
	if a.NodeID != nil {
		if err := tx.QueryRowContext(ctx, `SELECT owner_user_id IS ? FROM nodes WHERE network_id = ? AND node_id = ?`,
			p.User.UserID[:], a.NetworkID[:], a.NodeID[:]).Scan(&own); errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		} else if err != nil {
			return err
		}
		if !p.CanSeeNode(*a.NetworkID, own) {
			return store.ErrNotFound
		}
	}
	for _, perm := range append([]store.Permission{a.Permission}, a.Also...) {
		if !p.Can(perm, a.NetworkID, own) {
			return store.ErrForbidden
		}
	}
	return nil
}

// checkUserVisible lets staff see the accounts that share a network with them.
func checkUserVisible(ctx context.Context, tx *sql.Tx, p *store.Principal, userID store.ID) error {
	if p.IsOwner() {
		return nil // The operation itself reports an unknown account.
	}
	target, err := queryBindings(ctx, tx, `SELECT `+bindingColumns+` FROM role_bindings WHERE user_id = ?`, userID[:])
	if err != nil {
		return err
	}
	for _, b := range target {
		if b.NetworkID != nil && p.Can(store.PermUserRead, b.NetworkID, false) {
			return nil
		}
	}
	return store.ErrNotFound
}

// checkGrants applies the ceiling of ADR-198 to every requested role.
func checkGrants(ctx context.Context, tx *sql.Tx, p *store.Principal, a store.Access) error {
	for _, g := range a.Grants {
		if err := g.Validate(); err != nil {
			return err
		}
		if g.NetworkID != nil {
			if !p.CanSeeNetwork(*g.NetworkID) {
				return store.ErrNotFound
			}
			if err := requireRow(ctx, tx, `SELECT EXISTS(SELECT 1 FROM networks WHERE network_id = ?)`, g.NetworkID[:]); err != nil {
				return err
			}
		}
		if !p.CanGrant(g) {
			return store.ErrForbidden
		}
		if p.IsOwner() {
			continue
		}
		// Only an owner brings a new person into a network. Anyone else gets the
		// answer of an unknown user, or the check would show who has an account.
		if a.UserID == nil {
			return store.ErrForbidden
		}
		if err := requireRow(ctx, tx, `SELECT EXISTS(SELECT 1 FROM role_bindings WHERE user_id = ? AND network_id = ?)`,
			a.UserID[:], g.NetworkID[:]); err != nil {
			return err
		}
	}
	return nil
}

func checkBindingRemoval(ctx context.Context, tx *sql.Tx, p *store.Principal, bindingID store.ID) error {
	if !p.CanAnywhere(store.PermRoleGrant) {
		return store.ErrForbidden
	}
	b, err := getBindingTx(ctx, tx, bindingID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !p.Can(store.PermRoleRead, b.NetworkID, false)) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !p.CanGrant(store.RoleGrant{Role: b.Role, NetworkID: b.NetworkID}) {
		return store.ErrForbidden
	}
	return nil
}

func requireRow(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return store.ErrNotFound
	}
	return nil
}
