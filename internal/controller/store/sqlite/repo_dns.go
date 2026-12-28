package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/dnsconf"
)

func getDNSSettingsTx(ctx context.Context, tx *sql.Tx) (*store.DNSSettings, error) {
	var d store.DNSSettings
	err := tx.QueryRowContext(ctx, `SELECT base_domain, updated_at FROM dns_settings WHERE singleton_key = 1`).
		Scan(&d.BaseDomain, &d.UpdatedAt)
	return &d, err
}

// getNetworkDNSTx returns the disabled configuration for a network without a row.
func getNetworkDNSTx(ctx context.Context, tx *sql.Tx, networkID store.ID) (*store.NetworkDNS, error) {
	d := &store.NetworkDNS{NetworkID: networkID}
	var routes sql.NullString
	err := tx.QueryRowContext(ctx,
		`SELECT n.name, s.base_domain, COALESCE(d.enabled, 0), d.split_routes, COALESCE(d.updated_at, 0)
		 FROM networks n JOIN dns_settings s ON s.singleton_key = 1
		 LEFT JOIN network_dns d ON d.network_id = n.network_id
		 WHERE n.network_id = ?`, networkID[:]).
		Scan(&d.NetworkName, &d.BaseDomain, &d.Enabled, &routes, &d.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if routes.Valid {
		d.SplitRoutes, err = decodeRoutes(routes.String)
	}
	return d, err
}

func decodeRoutes(text string) ([]dnsconf.Route, error) {
	var routes []dnsconf.Route
	if err := json.Unmarshal([]byte(text), &routes); err != nil {
		return nil, fmt.Errorf("%w: split DNS routes", store.ErrStorage)
	}
	return routes, nil
}

// GetDNSSettings returns the base domain of the installation.
func (s *Store) GetDNSSettings(ctx context.Context) (*store.DNSSettings, error) {
	var out *store.DNSSettings
	err := s.withReadTx(ctx, "read DNS settings", func(tx *sql.Tx) (err error) {
		out, err = getDNSSettingsTx(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateDNSSettings changes the base domain for all networks at once.
func (s *Store) UpdateDNSSettings(ctx context.Context, params store.UpdateDNSSettingsParams) (*store.DNSSettings, error) {
	if err := dnsconf.ValidateBaseDomain(params.BaseDomain); err != nil {
		return nil, fmt.Errorf("%w: %w", store.ErrInvalidInput, err)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}
	err := s.withWriteTx(ctx, "update DNS settings", func(tx *sql.Tx) error {
		enabled, err := checkRoutesAgainst(ctx, tx, params.BaseDomain)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dns_settings SET base_domain = ?, updated_at = ? WHERE singleton_key = 1`,
			params.BaseDomain, params.NowUnix); err != nil {
			return err
		}
		for _, id := range enabled {
			if err := s.namesChanged(ctx, tx, id, store.ChangeKindDNS, params.NowUnix); err != nil {
				return err
			}
		}
		return s.insertAuditEvent(ctx, tx, nil, params.Audit)
	})
	if err != nil {
		return nil, err
	}
	return &store.DNSSettings{BaseDomain: params.BaseDomain, UpdatedAt: params.NowUnix}, nil
}

// checkRoutesAgainst refuses a base domain that a stored route overlaps, also one
// of a network whose DNS is off. It returns the networks whose DNS is on.
func checkRoutesAgainst(ctx context.Context, tx *sql.Tx, baseDomain string) ([]store.ID, error) {
	rows, err := tx.QueryContext(ctx, `SELECT network_id, enabled, split_routes FROM network_dns ORDER BY network_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var enabled []store.ID
	for rows.Next() {
		var idBytes []byte
		var on bool
		var text string
		if err := rows.Scan(&idBytes, &on, &text); err != nil {
			return nil, err
		}
		id, err := bytesToID(idBytes)
		if err != nil {
			return nil, err
		}
		routes, err := decodeRoutes(text)
		if err != nil {
			return nil, err
		}
		if err := dnsconf.ValidateRoutes(baseDomain, routes); err != nil {
			return nil, routesError(err)
		}
		if on {
			enabled = append(enabled, id)
		}
	}
	return enabled, rows.Err()
}

func routesError(err error) error {
	switch {
	case errors.Is(err, dnsconf.ErrRouteConflict):
		return store.ErrDNSRouteOverlap
	case errors.Is(err, dnsconf.ErrTooManyRoutes):
		return store.ErrDNSTooManyRoutes
	default:
		return store.ErrDNSRouteInvalid
	}
}

// GetNetworkDNS returns the DNS configuration of one network.
func (s *Store) GetNetworkDNS(ctx context.Context, networkID store.ID) (*store.NetworkDNS, error) {
	var out *store.NetworkDNS
	err := s.withReadTx(ctx, "read network DNS", func(tx *sql.Tx) (err error) {
		out, err = getNetworkDNSTx(ctx, tx, networkID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PutNetworkDNS replaces the DNS configuration of one network.
func (s *Store) PutNetworkDNS(ctx context.Context, params store.PutNetworkDNSParams) (*store.NetworkDNS, error) {
	if params.NetworkID.IsZero() {
		return nil, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}
	var out *store.NetworkDNS
	err := s.withWriteTx(ctx, "update network DNS", func(tx *sql.Tx) error {
		d, err := getNetworkDNSTx(ctx, tx, params.NetworkID)
		if err != nil {
			return err
		}
		if params.Enabled && !dnsconf.ValidLabel(d.NetworkName) {
			return store.ErrNotDNSLabel
		}
		routes, err := dnsconf.NormalizeRoutes(d.BaseDomain, params.SplitRoutes)
		if err != nil {
			return routesError(err)
		}
		text, err := json.Marshal(routes)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO network_dns (network_id, enabled, split_routes, updated_at) VALUES (?, ?, ?, ?)
			 ON CONFLICT (network_id) DO UPDATE SET enabled = excluded.enabled, split_routes = excluded.split_routes, updated_at = excluded.updated_at`,
			params.NetworkID[:], boolToInt(params.Enabled), string(text), params.NowUnix); err != nil {
			return err
		}
		if d.Enabled || params.Enabled {
			if err := s.namesChanged(ctx, tx, params.NetworkID, store.ChangeKindDNS, params.NowUnix); err != nil {
				return err
			}
		}
		if err := s.insertAuditEvent(ctx, tx, &params.NetworkID, params.Audit); err != nil {
			return err
		}
		d.Enabled, d.SplitRoutes, d.UpdatedAt = params.Enabled, routes, params.NowUnix
		out = d
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// networkRenamed keeps the DNS names of a network valid when its name changes.
func (s *Store) networkRenamed(ctx context.Context, tx *sql.Tx, net *store.Network, name string, nowUnix int64) error {
	d, err := getNetworkDNSTx(ctx, tx, net.NetworkID)
	if err != nil || !d.Enabled {
		return err
	}
	if !dnsconf.ValidLabel(name) {
		return store.ErrNotDNSLabel
	}
	return s.namesChanged(ctx, tx, net.NetworkID, store.ChangeKindDNS, nowUnix)
}

// namesChanged tells the agents of a network about new names. The policy revision
// stays: names give no access (ADR-209).
func (s *Store) namesChanged(ctx context.Context, tx *sql.Tx, networkID store.ID, kind string, nowUnix int64) error {
	net, err := getNetworkTx(ctx, tx, networkID)
	if err != nil {
		return err
	}
	_, err = s.insertOutboxEvent(ctx, tx, networkID, net.PolicyRevision, nil, kind, nowUnix)
	return err
}
