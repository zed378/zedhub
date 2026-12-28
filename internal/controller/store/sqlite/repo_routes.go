package sqlite

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/subnet"
)

const subnetRouteColumns = `route_id, network_id, node_id, prefix, state, advertised_at, updated_at, approved_at, approved_by, revoked_at, revoked_by`

func scanSubnetRoute(r rowScanner) (*store.SubnetRoute, error) { return scanRoute(r, subnet.Parse) }

// scanRoute reads a subnet route or an exit. parse accepts the prefixes of one kind only.
func scanRoute(r rowScanner, parse func(string) (netip.Prefix, error)) (*store.SubnetRoute, error) {
	var (
		routeIDB, netIDB, nodeIDB, approvedByB, revokedByB []byte
		prefixStr, stateStr                                string
		approvedAt, revokedAt                              sql.NullInt64
		out                                                store.SubnetRoute
	)
	if err := r.Scan(
		&routeIDB, &netIDB, &nodeIDB, &prefixStr, &stateStr,
		&out.AdvertisedAt, &out.UpdatedAt, &approvedAt, &approvedByB, &revokedAt, &revokedByB,
	); err != nil {
		return nil, err
	}
	var err error
	if out.RouteID, err = bytesToID(routeIDB); err != nil {
		return nil, err
	}
	if out.NetworkID, err = bytesToID(netIDB); err != nil {
		return nil, err
	}
	if out.NodeID, err = bytesToID(nodeIDB); err != nil {
		return nil, err
	}
	if out.Prefix, err = parse(prefixStr); err != nil {
		return nil, store.ErrStorage
	}
	out.State = store.SubnetRouteState(stateStr)
	if !out.State.IsValid() {
		return nil, store.ErrStorage
	}
	out.ApprovedAt = nullableInt(approvedAt)
	out.RevokedAt = nullableInt(revokedAt)
	if len(approvedByB) > 0 {
		id, err := bytesToID(approvedByB)
		if err != nil {
			return nil, err
		}
		out.ApprovedBy = &id
	}
	if len(revokedByB) > 0 {
		id, err := bytesToID(revokedByB)
		if err != nil {
			return nil, err
		}
		out.RevokedBy = &id
	}
	return &out, nil
}

func querySubnetRoutes(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]store.SubnetRoute, error) {
	return queryRoutes(ctx, tx, scanSubnetRoute, query, args...)
}

func queryRoutes(ctx context.Context, tx *sql.Tx, scan func(rowScanner) (*store.SubnetRoute, error), query string, args ...any) ([]store.SubnetRoute, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []store.SubnetRoute
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func getSubnetRouteTx(ctx context.Context, tx *sql.Tx, networkID, routeID store.ID) (*store.SubnetRoute, error) {
	return scanSubnetRoute(tx.QueryRowContext(ctx,
		`SELECT `+subnetRouteColumns+` FROM subnet_routes WHERE network_id = ? AND route_id = ?`,
		networkID[:], routeID[:]))
}

// approvedRoutesTx returns approved routes of active nodes ordered by node_id then prefix.
func approvedRoutesTx(ctx context.Context, tx *sql.Tx, networkID store.ID) ([]store.SubnetRoute, error) {
	out, err := querySubnetRoutes(ctx, tx,
		`SELECT r.route_id, r.network_id, r.node_id, r.prefix, r.state, r.advertised_at, r.updated_at, r.approved_at, r.approved_by, r.revoked_at, r.revoked_by
		 FROM subnet_routes r
		 JOIN nodes n ON n.network_id = r.network_id AND n.node_id = r.node_id
		 WHERE r.network_id = ? AND r.state = 'approved' AND n.state = 'active'`,
		networkID[:])
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b store.SubnetRoute) int {
		return cmp.Or(bytes.Compare(a.NodeID[:], b.NodeID[:]), subnet.Compare(a.Prefix, b.Prefix))
	})
	return out, nil
}

func routeAudit(in store.AuditInput, routeID, nodeID store.ID, prefix netip.Prefix) (store.AuditInput, error) {
	in = auditWithTarget(in, routeID)
	in.MetadataJSON = ""
	return withMetadata(in, map[string]any{
		"nodeId": nodeID.String(),
		"prefix": prefix.String(),
	})
}

func trimEndedRoutesTx(ctx context.Context, tx *sql.Tx, networkID, nodeID, keepID store.ID) error {
	var keepArg any
	if !keepID.IsZero() {
		keepArg = keepID[:]
	}
	_, err := tx.ExecContext(ctx,
		`DELETE FROM subnet_routes
		 WHERE route_id IN (
		   SELECT route_id FROM subnet_routes
		   WHERE network_id = ? AND node_id = ? AND state IN ('withdrawn', 'revoked')
		   ORDER BY (route_id IS ?) DESC, updated_at DESC, route_id DESC
		   LIMIT -1 OFFSET ?
		 )`,
		networkID[:], nodeID[:], keepArg, store.MaxEndedSubnetRoutesPerNode)
	return err
}

// withdrawNodeRoutesTx withdraws all advertised and approved routes of a removed node (ADR-214).
func (s *Store) withdrawNodeRoutesTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, nowUnix int64) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE subnet_routes
		 SET state = 'withdrawn', updated_at = ?, approved_at = NULL, approved_by = NULL, revoked_at = NULL, revoked_by = NULL
		 WHERE network_id = ? AND node_id = ? AND state IN ('advertised', 'approved')`,
		nowUnix, networkID[:], nodeID[:]); err != nil {
		return err
	}
	return trimEndedRoutesTx(ctx, tx, networkID, nodeID, store.ID{})
}

func (s *Store) SetAdvertisedRoutes(ctx context.Context, networkID, nodeID store.ID, prefixes []netip.Prefix, nowUnix int64) (int, error) {
	if networkID.IsZero() || nodeID.IsZero() {
		return 0, fmt.Errorf("%w: network_id and node_id are required", store.ErrInvalidInput)
	}
	strs := make([]string, len(prefixes))
	for i, p := range prefixes {
		strs[i] = p.String()
	}
	parsed, err := subnet.ParseList(strs)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", store.ErrInvalidInput, err)
	}

	err = s.withWriteTx(ctx, "set advertised routes", func(tx *sql.Tx) error {
		net, err := getNetworkTx(ctx, tx, networkID)
		if err != nil {
			return err
		}
		v4, err := netip.ParsePrefix(net.IPv4Prefix)
		if err != nil {
			return store.ErrStorage
		}
		v6, err := netip.ParsePrefix(net.IPv6ULAPrefix)
		if err != nil {
			return store.ErrStorage
		}
		overlay := []netip.Prefix{v4, v6}
		for _, p := range parsed {
			if subnet.Overlaps(p, overlay) {
				return fmt.Errorf("%w: prefix overlaps network overlay", store.ErrInvalidInput)
			}
		}

		var stateStr string
		if err := tx.QueryRowContext(ctx,
			`SELECT state FROM nodes WHERE network_id = ? AND node_id = ?`,
			networkID[:], nodeID[:]).Scan(&stateStr); err != nil {
			return err
		}
		if store.NodeState(stateStr) != store.NodeStateActive {
			return store.ErrInvalidTransition
		}

		existing, err := querySubnetRoutes(ctx, tx,
			`SELECT `+subnetRouteColumns+` FROM subnet_routes WHERE network_id = ? AND node_id = ?`,
			networkID[:], nodeID[:])
		if err != nil {
			return err
		}
		byPrefix := make(map[string]store.SubnetRoute, len(existing))
		for _, r := range existing {
			byPrefix[r.Prefix.String()] = r
		}
		offered := make(map[string]netip.Prefix, len(parsed))
		for _, p := range parsed {
			offered[p.String()] = p
		}

		changed := false
		approvedEnded := false
		for _, r := range existing {
			if _, keep := offered[r.Prefix.String()]; keep {
				continue
			}
			if r.State != store.SubnetRouteAdvertised && r.State != store.SubnetRouteApproved {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE subnet_routes
				 SET state = 'withdrawn', updated_at = ?, approved_at = NULL, approved_by = NULL, revoked_at = NULL, revoked_by = NULL
				 WHERE network_id = ? AND route_id = ?`,
				nowUnix, networkID[:], r.RouteID[:]); err != nil {
				return err
			}
			changed = true
			if r.State == store.SubnetRouteApproved {
				approvedEnded = true
				audit, err := routeAudit(store.AuditInput{
					Actor:      store.RouteWithdrawActor(nodeID),
					Action:     store.AuditActionRouteWithdraw,
					TargetType: "subnet_route",
					Outcome:    "success",
					OccurredAt: nowUnix,
				}, r.RouteID, nodeID, r.Prefix)
				if err != nil {
					return err
				}
				if err := s.insertAuditEvent(ctx, tx, &networkID, audit); err != nil {
					return err
				}
			}
		}

		for _, p := range parsed {
			key := p.String()
			if r, ok := byPrefix[key]; ok {
				if r.State == store.SubnetRouteWithdrawn || r.State == store.SubnetRouteRevoked {
					if _, err := tx.ExecContext(ctx,
						`UPDATE subnet_routes
						 SET state = 'advertised', advertised_at = ?, updated_at = ?, approved_at = NULL, approved_by = NULL, revoked_at = NULL, revoked_by = NULL
						 WHERE network_id = ? AND route_id = ?`,
						nowUnix, nowUnix, networkID[:], r.RouteID[:]); err != nil {
						return err
					}
					changed = true
				}
				continue
			}
			routeID, err := store.NewID()
			if err != nil {
				return err
			}
			family := 4
			if p.Addr().Is6() {
				family = 6
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, 'advertised', ?, ?)`,
				routeID[:], networkID[:], nodeID[:], key, family, nowUnix, nowUnix); err != nil {
				return err
			}
			changed = true
		}

		if changed {
			if err := trimEndedRoutesTx(ctx, tx, networkID, nodeID, store.ID{}); err != nil {
				return err
			}
		}
		if approvedEnded {
			revision, err := s.incrementPolicyRevision(ctx, tx, networkID, nowUnix)
			if err != nil {
				return err
			}
			if _, err := s.insertOutboxEvent(ctx, tx, networkID, revision, nil, store.RouteUpdatedChangeKind, nowUnix); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(parsed), nil
}

func (s *Store) ListSubnetRoutes(ctx context.Context, networkID store.ID, filter store.SubnetRouteFilter, req store.PageRequest) (*store.Page[store.SubnetRoute], error) {
	if networkID.IsZero() {
		return nil, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	if filter.State != nil && !filter.State.IsValid() {
		return nil, fmt.Errorf("%w: invalid subnet route state", store.ErrInvalidInput)
	}
	if filter.NodeID != nil && filter.NodeID.IsZero() {
		return nil, fmt.Errorf("%w: invalid node_id", store.ErrInvalidInput)
	}
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(
		`SELECT `+subnetRouteColumns+` FROM subnet_routes WHERE network_id = ?`,
		"advertised_at", "route_id", req,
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
	page := &store.Page[store.SubnetRoute]{}
	err = s.withReadTx(ctx, "list subnet routes", func(tx *sql.Tx) error {
		if _, err := getNetworkTx(ctx, tx, networkID); err != nil {
			return err
		}
		items, err := querySubnetRoutes(ctx, tx, query, args...)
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

func (s *Store) GetSubnetRoute(ctx context.Context, networkID, routeID store.ID) (*store.SubnetRoute, error) {
	if networkID.IsZero() || routeID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and route_id are required", store.ErrInvalidInput)
	}
	var out *store.SubnetRoute
	err := s.withReadTx(ctx, "get subnet route", func(tx *sql.Tx) (err error) {
		out, err = getSubnetRouteTx(ctx, tx, networkID, routeID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func validateRouteAction(params store.SubnetRouteActionParams) error {
	if params.NetworkID.IsZero() || params.RouteID.IsZero() || params.ActorID.IsZero() {
		return fmt.Errorf("%w: network_id, route_id and actor_id are required", store.ErrInvalidInput)
	}
	return params.Audit.Validate()
}

func (s *Store) ApproveSubnetRoute(ctx context.Context, params store.SubnetRouteActionParams) (*store.SubnetRoute, error) {
	if err := validateRouteAction(params); err != nil {
		return nil, err
	}
	var out *store.SubnetRoute
	err := s.withWriteTx(ctx, "approve subnet route", func(tx *sql.Tx) error {
		r, err := getSubnetRouteTx(ctx, tx, params.NetworkID, params.RouteID)
		if err != nil {
			return err
		}
		switch r.State {
		case store.SubnetRouteApproved:
			out = r
			return nil
		case store.SubnetRouteWithdrawn, store.SubnetRouteRevoked:
			return store.ErrConflict
		}

		var nodeState string
		if err := tx.QueryRowContext(ctx,
			`SELECT state FROM nodes WHERE network_id = ? AND node_id = ?`,
			params.NetworkID[:], r.NodeID[:]).Scan(&nodeState); err != nil {
			return err
		}
		if store.NodeState(nodeState) != store.NodeStateActive {
			return store.ErrConflict
		}

		// Refuse overlap with approved prefixes of other nodes, including disabled and expired ones (ADR-214).
		rows, err := tx.QueryContext(ctx,
			`SELECT prefix FROM subnet_routes WHERE network_id = ? AND state = 'approved' AND node_id <> ? AND family = ?`,
			params.NetworkID[:], r.NodeID[:], r.Family())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var prefStr string
			if err := rows.Scan(&prefStr); err != nil {
				return err
			}
			other, err := subnet.Parse(prefStr)
			if err != nil {
				return store.ErrStorage
			}
			if other.Overlaps(r.Prefix) {
				return store.ErrSubnetRouteConflict
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}

		var approvedCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM subnet_routes WHERE network_id = ? AND state = 'approved'`,
			params.NetworkID[:]).Scan(&approvedCount); err != nil {
			return err
		}
		if approvedCount >= subnet.MaxPerNetwork {
			return store.ErrSubnetRouteLimit
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE subnet_routes
			 SET state = 'approved', updated_at = ?, approved_at = ?, approved_by = ?, revoked_at = NULL, revoked_by = NULL
			 WHERE network_id = ? AND route_id = ? AND state = 'advertised'`,
			params.NowUnix, params.NowUnix, params.ActorID[:], params.NetworkID[:], params.RouteID[:])
		if err := mustAffectOne(res, err, store.ErrConflict); err != nil {
			return err
		}

		revision, err := s.incrementPolicyRevision(ctx, tx, params.NetworkID, params.NowUnix)
		if err != nil {
			return err
		}
		audit, err := routeAudit(params.Audit, params.RouteID, r.NodeID, r.Prefix)
		if err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, &params.NetworkID, audit); err != nil {
			return err
		}
		if _, err := s.insertOutboxEvent(ctx, tx, params.NetworkID, revision, nil, store.RouteUpdatedChangeKind, params.NowUnix); err != nil {
			return err
		}
		out, err = getSubnetRouteTx(ctx, tx, params.NetworkID, params.RouteID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) RevokeSubnetRoute(ctx context.Context, params store.SubnetRouteActionParams) (*store.SubnetRoute, error) {
	if err := validateRouteAction(params); err != nil {
		return nil, err
	}
	var out *store.SubnetRoute
	err := s.withWriteTx(ctx, "revoke subnet route", func(tx *sql.Tx) error {
		r, err := getSubnetRouteTx(ctx, tx, params.NetworkID, params.RouteID)
		if err != nil {
			return err
		}
		switch r.State {
		case store.SubnetRouteRevoked:
			out = r
			return nil
		case store.SubnetRouteWithdrawn:
			return store.ErrConflict
		}
		wasApproved := r.State == store.SubnetRouteApproved

		res, err := tx.ExecContext(ctx,
			`UPDATE subnet_routes
			 SET state = 'revoked', updated_at = ?, approved_at = NULL, approved_by = NULL, revoked_at = ?, revoked_by = ?
			 WHERE network_id = ? AND route_id = ? AND state IN ('advertised', 'approved')`,
			params.NowUnix, params.NowUnix, params.ActorID[:], params.NetworkID[:], params.RouteID[:])
		if err := mustAffectOne(res, err, store.ErrConflict); err != nil {
			return err
		}
		if err := trimEndedRoutesTx(ctx, tx, params.NetworkID, r.NodeID, params.RouteID); err != nil {
			return err
		}
		if wasApproved {
			revision, err := s.incrementPolicyRevision(ctx, tx, params.NetworkID, params.NowUnix)
			if err != nil {
				return err
			}
			if _, err := s.insertOutboxEvent(ctx, tx, params.NetworkID, revision, nil, store.RouteUpdatedChangeKind, params.NowUnix); err != nil {
				return err
			}
		}
		audit, err := routeAudit(params.Audit, params.RouteID, r.NodeID, r.Prefix)
		if err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, &params.NetworkID, audit); err != nil {
			return err
		}
		out, err = getSubnetRouteTx(ctx, tx, params.NetworkID, params.RouteID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
