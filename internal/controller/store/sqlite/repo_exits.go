package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/subnet"
)

const exitColumns = `exit_id, network_id, node_id, prefix, state, advertised_at, updated_at, approved_at, approved_by, revoked_at, revoked_by`

func scanExit(r rowScanner) (*store.ExitRoute, error) {
	return scanRoute(r, func(s string) (netip.Prefix, error) {
		for _, p := range subnet.Defaults {
			if s == p.String() {
				return p, nil
			}
		}
		return netip.Prefix{}, store.ErrStorage
	})
}

func queryExits(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]store.ExitRoute, error) {
	return queryRoutes(ctx, tx, scanExit, query, args...)
}

func getExitTx(ctx context.Context, tx *sql.Tx, networkID, exitID store.ID) (*store.ExitRoute, error) {
	return scanExit(tx.QueryRowContext(ctx,
		`SELECT `+exitColumns+` FROM exit_routes WHERE network_id = ? AND exit_id = ?`, networkID[:], exitID[:]))
}

// approvedExitsTx returns the approved exits of active nodes.
func approvedExitsTx(ctx context.Context, tx *sql.Tx, networkID store.ID) ([]store.ExitRoute, error) {
	return queryExits(ctx, tx,
		`SELECT `+exitColumns+` FROM exit_routes e
		 WHERE network_id = ? AND state = 'approved'
		   AND EXISTS (SELECT 1 FROM nodes n WHERE n.network_id = e.network_id AND n.node_id = e.node_id AND n.state = 'active')
		 ORDER BY node_id, prefix`, networkID[:])
}

// withdrawNodeExitsTx ends the offers of a removed node.
func withdrawNodeExitsTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, nowUnix int64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE exit_routes SET state = 'withdrawn', updated_at = ?, approved_at = NULL, approved_by = NULL
		 WHERE network_id = ? AND node_id = ? AND state IN ('advertised', 'approved')`,
		nowUnix, networkID[:], nodeID[:])
	return err
}

// exitsChangedTx lets every node of the network see a change of the approved exits.
func (s *Store) exitsChangedTx(ctx context.Context, tx *sql.Tx, networkID store.ID, nowUnix int64) error {
	revision, err := s.incrementPolicyRevision(ctx, tx, networkID, nowUnix)
	if err != nil {
		return err
	}
	_, err = s.insertOutboxEvent(ctx, tx, networkID, revision, nil, store.RouteUpdatedChangeKind, nowUnix)
	return err
}

// SetExitOffer replaces the offer of a node. A family that comes back needs a new
// approval (AB-19).
func (s *Store) SetExitOffer(ctx context.Context, networkID, nodeID store.ID, ipv4, ipv6 bool, nowUnix int64) error {
	if networkID.IsZero() || nodeID.IsZero() {
		return fmt.Errorf("%w: network_id and node_id are required", store.ErrInvalidInput)
	}
	return s.withWriteTx(ctx, "set exit offer", func(tx *sql.Tx) error {
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM nodes WHERE network_id = ? AND node_id = ?`,
			networkID[:], nodeID[:]).Scan(&state); err != nil {
			return err
		}
		if store.NodeState(state) != store.NodeStateActive {
			return store.ErrInvalidTransition
		}
		existing, err := queryExits(ctx, tx, `SELECT `+exitColumns+` FROM exit_routes WHERE network_id = ? AND node_id = ?`,
			networkID[:], nodeID[:])
		if err != nil {
			return err
		}
		approvedEnded := false
		for i, offered := range [2]bool{ipv4, ipv6} {
			prefix := subnet.Defaults[i]
			at := slices.IndexFunc(existing, func(e store.ExitRoute) bool { return e.Prefix == prefix })
			if at < 0 {
				if !offered {
					continue
				}
				id, err := store.NewID()
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO exit_routes (exit_id, network_id, node_id, prefix, state, advertised_at, updated_at)
					 VALUES (?, ?, ?, ?, 'advertised', ?, ?)`,
					id[:], networkID[:], nodeID[:], prefix.String(), nowUnix, nowUnix); err != nil {
					return err
				}
				continue
			}
			old := existing[at]
			if live := old.State == store.SubnetRouteAdvertised || old.State == store.SubnetRouteApproved; live == offered {
				continue
			}
			if offered {
				if _, err := tx.ExecContext(ctx,
					`UPDATE exit_routes SET state = 'advertised', advertised_at = ?, updated_at = ?, revoked_at = NULL, revoked_by = NULL
					 WHERE exit_id = ?`, nowUnix, nowUnix, old.RouteID[:]); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE exit_routes SET state = 'withdrawn', updated_at = ?, approved_at = NULL, approved_by = NULL WHERE exit_id = ?`,
				nowUnix, old.RouteID[:]); err != nil {
				return err
			}
			if old.State != store.SubnetRouteApproved {
				continue
			}
			approvedEnded = true
			audit, err := routeAudit(store.AuditInput{
				Actor: store.RouteWithdrawActor(nodeID), Action: store.AuditActionExitWithdraw,
				TargetType: "exit_route", Outcome: "success", OccurredAt: nowUnix,
			}, old.RouteID, nodeID, prefix)
			if err != nil {
				return err
			}
			if err := s.insertAuditEvent(ctx, tx, &networkID, audit); err != nil {
				return err
			}
		}
		if !approvedEnded {
			return nil
		}
		return s.exitsChangedTx(ctx, tx, networkID, nowUnix)
	})
}

func (s *Store) ListExits(ctx context.Context, networkID store.ID, filter store.SubnetRouteFilter, req store.PageRequest) (*store.Page[store.ExitRoute], error) {
	if networkID.IsZero() || filter.State != nil && !filter.State.IsValid() || filter.NodeID != nil && filter.NodeID.IsZero() {
		return nil, fmt.Errorf("%w: invalid exit list", store.ErrInvalidInput)
	}
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(
		`SELECT `+exitColumns+` FROM exit_routes WHERE network_id = ?`, "advertised_at", "exit_id", req,
		func(q string, _ []any) (string, []any) {
			a := []any{networkID[:]}
			if filter.State != nil {
				q += ` AND state = ?`
				a = append(a, string(*filter.State))
			}
			if filter.NodeID != nil {
				q += ` AND node_id = ?`
				a = append(a, filter.NodeID[:])
			}
			return q, a
		})
	if err != nil {
		return nil, err
	}
	page := &store.Page[store.ExitRoute]{}
	err = s.withReadTx(ctx, "list exits", func(tx *sql.Tx) error {
		if _, err := getNetworkTx(ctx, tx, networkID); err != nil {
			return err
		}
		items, err := queryExits(ctx, tx, query, args...)
		if err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			page.NextCursor = encodeTimeIDCursor(last.AdvertisedAt, last.RouteID)
			items = items[:limit]
		}
		page.Items = items
		return nil
	})
	if err != nil {
		return nil, err
	}
	return page, nil
}

func (s *Store) GetExit(ctx context.Context, networkID, exitID store.ID) (*store.ExitRoute, error) {
	if networkID.IsZero() || exitID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and exit_id are required", store.ErrInvalidInput)
	}
	var out *store.ExitRoute
	err := s.withReadTx(ctx, "get exit", func(tx *sql.Tx) (err error) {
		out, err = getExitTx(ctx, tx, networkID, exitID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) ApproveExit(ctx context.Context, params store.SubnetRouteActionParams) (*store.ExitRoute, error) {
	return s.decideExit(ctx, params, store.SubnetRouteApproved, func(tx *sql.Tx, e *store.ExitRoute) error {
		if e.State != store.SubnetRouteAdvertised {
			return store.ErrConflict
		}
		var active bool
		var others int
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM nodes WHERE network_id = ?1 AND node_id = ?2 AND state = 'active'),
			        (SELECT COUNT(DISTINCT node_id) FROM exit_routes WHERE network_id = ?1 AND state = 'approved' AND node_id <> ?2)`,
			params.NetworkID[:], e.NodeID[:]).Scan(&active, &others); err != nil {
			return err
		}
		if !active {
			return store.ErrConflict
		}
		if others >= store.MaxExitsPerNetwork {
			return store.ErrExitLimit
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE exit_routes SET state = 'approved', updated_at = ?1, approved_at = ?1, approved_by = ?2 WHERE exit_id = ?3`,
			params.NowUnix, params.ActorID[:], e.RouteID[:])
		return err
	})
}

// RevokeExit also rejects an offer that nobody approved.
func (s *Store) RevokeExit(ctx context.Context, params store.SubnetRouteActionParams) (*store.ExitRoute, error) {
	return s.decideExit(ctx, params, store.SubnetRouteRevoked, func(tx *sql.Tx, e *store.ExitRoute) error {
		if e.State == store.SubnetRouteWithdrawn {
			return store.ErrConflict
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE exit_routes SET state = 'revoked', updated_at = ?1, approved_at = NULL, approved_by = NULL, revoked_at = ?1, revoked_by = ?2
			 WHERE exit_id = ?3`,
			params.NowUnix, params.ActorID[:], e.RouteID[:])
		return err
	})
}

// decideExit runs one decision of an administrator. A repeated decision changes nothing.
func (s *Store) decideExit(ctx context.Context, params store.SubnetRouteActionParams, target store.SubnetRouteState, change func(*sql.Tx, *store.ExitRoute) error) (*store.ExitRoute, error) {
	if err := validateRouteAction(params); err != nil {
		return nil, err
	}
	var out *store.ExitRoute
	err := s.withWriteTx(ctx, "decide exit", func(tx *sql.Tx) error {
		e, err := getExitTx(ctx, tx, params.NetworkID, params.RouteID)
		if err != nil {
			return err
		}
		if e.State == target {
			out = e
			return nil
		}
		if err := change(tx, e); err != nil {
			return err
		}
		if target == store.SubnetRouteApproved || e.State == store.SubnetRouteApproved {
			if err := s.exitsChangedTx(ctx, tx, params.NetworkID, params.NowUnix); err != nil {
				return err
			}
		}
		audit, err := routeAudit(params.Audit, params.RouteID, e.NodeID, e.Prefix)
		if err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, &params.NetworkID, audit); err != nil {
			return err
		}
		out, err = getExitTx(ctx, tx, params.NetworkID, params.RouteID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
