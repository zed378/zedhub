package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	"github.com/zed378/zedhub/internal/controller/policy"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/subnet"
)

type policyHead struct {
	documentID store.ID
	revision   uint64
	raw        []byte
}

// policyHeadTx returns nil when the echo grants still decide. A pointer without
// its document, or a history without a pointer, is a damaged database and never
// leads back to the grants.
func policyHeadTx(ctx context.Context, tx *sql.Tx, networkID store.ID) (*policyHead, error) {
	var current int64
	var pointer, raw []byte
	var revision sql.NullInt64
	var published bool
	if err := tx.QueryRowContext(ctx,
		`SELECT n.policy_revision, n.policy_document_id, r.revision, r.document,
		        EXISTS (SELECT 1 FROM policy_revisions h WHERE h.network_id = n.network_id)
		 FROM networks n
		 LEFT JOIN policy_revisions r ON r.document_id = n.policy_document_id AND r.network_id = n.network_id
		 WHERE n.network_id = ?`, networkID[:],
	).Scan(&current, &pointer, &revision, &raw, &published); err != nil {
		return nil, err
	}
	if pointer == nil {
		if published {
			return nil, store.ErrStorage
		}
		return nil, nil
	}
	id, err := bytesToID(pointer)
	if err != nil {
		return nil, err
	}
	if !revision.Valid || revision.Int64 <= 0 || revision.Int64 > current {
		return nil, store.ErrStorage
	}
	return &policyHead{documentID: id, revision: uint64(revision.Int64), raw: raw}, nil
}

// requireEchoGrantsTx refuses work on grants that no longer decide anything. An
// unknown network is left to the caller.
func requireEchoGrantsTx(ctx context.Context, tx *sql.Tx, networkID store.ID) error {
	head, err := policyHeadTx(ctx, tx, networkID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil && head != nil {
		return store.ErrPolicyActive
	}
	return err
}

// policyFactsTx reads what a policy is applied to. A nil time keeps nodes with
// an expired key, like the untimed snapshot does. Users are read only for a document that names some.
func policyFactsTx(ctx context.Context, tx *sql.Tx, net *store.Network, doc *policy.Document, nowUnix *int64) (policy.Facts, error) {
	var f policy.Facts
	var err error
	if f.IPv4Prefix, err = netip.ParsePrefix(net.IPv4Prefix); err != nil {
		return f, store.ErrStorage
	}
	if f.IPv6Prefix, err = netip.ParsePrefix(net.IPv6ULAPrefix); err != nil {
		return f, store.ErrStorage
	}
	nodes, err := tx.QueryContext(ctx,
		`SELECT n.node_id, a.ipv4, a.ipv6, n.owner_user_id,
		        (SELECT group_concat(hex(t.tag_id), '') FROM node_tags t WHERE t.network_id = n.network_id AND t.node_id = n.node_id)
		 FROM nodes n
		 JOIN node_public_keys k ON k.network_id = n.network_id AND k.node_id = n.node_id AND k.superseded_at IS NULL
		 JOIN address_allocations a ON a.network_id = n.network_id AND a.node_id = n.node_id
		 WHERE n.network_id = ? AND n.state = 'active' AND (? IS NULL OR k.expires_at - ? > ?)
		 ORDER BY n.node_id
		 LIMIT ?`, net.NetworkID[:], nowUnix, store.KeyExpiryMarginSeconds, nowUnix, policy.MaxNodes+1)
	if err != nil {
		return f, err
	}
	defer func() { _ = nodes.Close() }()
	for nodes.Next() {
		var idB, ip4B, ip6B, ownerB []byte
		var tags sql.NullString
		if err := nodes.Scan(&idB, &ip4B, &ip6B, &ownerB, &tags); err != nil {
			return f, err
		}
		var n policy.Node
		if n.ID, err = bytesToID(idB); err != nil {
			return f, err
		}
		ip4, err := bytesTo4(ip4B)
		if err != nil {
			return f, err
		}
		ip6, err := bytesTo16(ip6B)
		if err != nil {
			return f, err
		}
		if ownerB != nil {
			owner, err := bytesToID(ownerB)
			if err != nil {
				return f, err
			}
			n.Owner = &owner
		}
		if n.Tags, err = parseTagIDs(tags.String); err != nil {
			return f, err
		}
		n.IPv4, n.IPv6 = netip.AddrFrom4(ip4), netip.AddrFrom16(ip6)
		f.Nodes = append(f.Nodes, n)
	}
	if err := nodes.Err(); err != nil {
		return f, err
	}
	routes, err := approvedRoutesTx(ctx, tx, net.NetworkID)
	if err != nil {
		return f, err
	}
	for _, r := range routes {
		f.Routes = append(f.Routes, policy.Route{Node: r.NodeID, Prefix: r.Prefix})
	}
	exits, err := approvedExitsTx(ctx, tx, net.NetworkID)
	if err != nil {
		return f, err
	}
	for _, e := range exits {
		family := policy.IPv4
		if e.Family() == 6 {
			family = policy.IPv6
		}
		f.Exits = append(f.Exits, policy.Exit{Node: e.NodeID, Family: family})
	}
	if f.Tags, err = networkTagIDsTx(ctx, tx, net.NetworkID); err != nil || !doc.NamesUsers() {
		return f, err
	}

	users, err := tx.QueryContext(ctx,
		`SELECT DISTINCT b.user_id FROM role_bindings b JOIN users u ON u.user_id = b.user_id
		 WHERE b.network_id = ? AND u.state = 'active'`, net.NetworkID[:])
	if err != nil {
		return f, err
	}
	defer func() { _ = users.Close() }()
	f.Users = map[store.ID]bool{}
	for users.Next() {
		var idB []byte
		if err := users.Scan(&idB); err != nil {
			return f, err
		}
		id, err := bytesToID(idB)
		if err != nil {
			return f, err
		}
		f.Users[id] = true
	}
	return f, users.Err()
}

// appliedPolicyTx applies the policy in force. Without a policy it returns nil.
func appliedPolicyTx(ctx context.Context, tx *sql.Tx, net *store.Network, nowUnix *int64, tests bool) (*policyHead, *policy.Policy, []policy.Node, error) {
	head, err := policyHeadTx(ctx, tx, net.NetworkID)
	if err != nil || head == nil {
		return nil, nil, nil, err
	}
	doc, err := policy.Parse(head.raw)
	if err != nil {
		return nil, nil, nil, store.ErrStorage
	}
	if !tests {
		doc.Tests = nil
	}
	facts, err := policyFactsTx(ctx, tx, net, doc, nowUnix)
	if err != nil {
		return nil, nil, nil, err
	}
	p, err := policy.Apply(doc, facts)
	if err != nil {
		return nil, nil, nil, store.ErrStorage
	}
	return head, p, facts.Nodes, nil
}

// activePolicyTx returns the policy that decides who sees whom, or nil when the
// echo grants do.
func activePolicyTx(ctx context.Context, tx *sql.Tx, net *store.Network, nowUnix *int64) (*policy.Policy, error) {
	_, p, _, err := appliedPolicyTx(ctx, tx, net, nowUnix, false)
	return p, err
}

type peerPermissions struct {
	in, out             []store.PeerPermission
	exitsIn, exitsOut   []store.PeerPermission
	routesIn, routesOut []store.RoutePermission
	routes              []netip.Prefix // sorted, each once
}

// peerPermissionsOf compiles the view of one node. A view that has grown too
// large after the publication is empty (ADR-202); the policy status warns.
func peerPermissionsOf(p *policy.Policy, self store.ID) (map[store.ID]peerPermissions, error) {
	view, err := p.View(self)
	if errors.Is(err, policy.ErrViewTooLarge) {
		return nil, nil
	}
	if err != nil {
		return nil, store.ErrStorage
	}
	out := make(map[store.ID]peerPermissions, len(view.Peers))
	for _, r := range view.Inbound {
		of := out[r.Peer]
		of.in = append(of.in, peerPermission(r))
		out[r.Peer] = of
	}
	for _, r := range view.Outbound {
		of := out[r.Peer]
		of.out = append(of.out, peerPermission(r))
		out[r.Peer] = of
	}
	for _, r := range view.ExitsIn {
		of := out[r.Peer]
		of.exitsIn = append(of.exitsIn, peerPermission(r))
		out[r.Peer] = of
	}
	for _, r := range view.ExitsOut {
		of := out[r.Peer]
		of.exitsOut = append(of.exitsOut, peerPermission(r))
		out[r.Peer] = of
	}
	for _, r := range view.RoutesIn {
		of := out[r.Peer]
		of.routesIn = append(of.routesIn, routePermission(r))
		out[r.Peer] = of
	}
	for _, r := range view.RoutesOut {
		of := out[r.Peer]
		of.routesOut = append(of.routesOut, routePermission(r))
		if !slices.Contains(of.routes, r.Route) {
			of.routes = append(of.routes, r.Route)
			slices.SortFunc(of.routes, subnet.Compare)
		}
		out[r.Peer] = of
	}
	return out, nil
}

func routePermission(r policy.RouteRule) store.RoutePermission {
	return store.RoutePermission{Destination: r.Destination, Protocol: string(r.Protocol), Ports: portSpans(r.Ports)}
}

func portSpans(ports []policy.PortRange) []store.PortSpan {
	var out []store.PortSpan
	for _, x := range ports {
		out = append(out, store.PortSpan(x))
	}
	return out
}

func peerPermission(r policy.PeerRule) store.PeerPermission {
	return store.PeerPermission{IPv6: r.Family == policy.IPv6, Protocol: string(r.Protocol), Ports: portSpans(r.Ports)}
}

// SetNodeNetmapContents records what the netmaps of a node can carry. If the
// policy gives the node something that depends on it, its view changes, so the
// policy revision rises: agents refuse other content under the same one (ADR-203).
func (s *Store) SetNodeNetmapContents(ctx context.Context, networkID, nodeID store.ID, contents store.NetmapContents, nowUnix int64) error {
	return s.withWriteTx(ctx, "set node netmap contents", func(tx *sql.Tx) error {
		var old store.NetmapContents
		err := tx.QueryRowContext(ctx,
			`SELECT netmap_filter, netmap_routes, netmap_exits FROM nodes WHERE network_id = ? AND node_id = ? AND state = 'active'`,
			networkID[:], nodeID[:]).Scan(&old.Filter, &old.Routes, &old.Exits)
		if errors.Is(err, sql.ErrNoRows) || err == nil && old == contents {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET netmap_filter = ?, netmap_routes = ?, netmap_exits = ? WHERE network_id = ? AND node_id = ?`,
			contents.Filter, contents.Routes, contents.Exits, networkID[:], nodeID[:]); err != nil {
			return err
		}
		head, err := policyHeadTx(ctx, tx, networkID)
		if err != nil || head == nil {
			return err
		}
		if old.Filter == contents.Filter {
			var routes, exits []store.SubnetRoute
			if old.Routes != contents.Routes {
				if routes, err = approvedRoutesTx(ctx, tx, networkID); err != nil {
					return err
				}
			}
			if old.Exits != contents.Exits {
				if exits, err = approvedExitsTx(ctx, tx, networkID); err != nil {
					return err
				}
			}
			if len(routes)+len(exits) == 0 {
				return nil
			}
		}
		revision, err := s.incrementPolicyRevision(ctx, tx, networkID, nowUnix)
		if err != nil {
			return err
		}
		_, err = s.insertOutboxEvent(ctx, tx, networkID, revision, &nodeID, store.NodeProtocolChangeKind, nowUnix)
		return err
	})
}

// seeEachOther tells whether both nodes are in the view of the other one. A view that
// is too large is empty, so a relay token would lead nowhere.
func seeEachOther(p *policy.Policy, a, b store.ID) (bool, error) {
	for _, pair := range [2][2]store.ID{{a, b}, {b, a}} {
		peers, err := peerPermissionsOf(p, pair[0])
		if err != nil {
			return false, err
		}
		if _, ok := peers[pair[1]]; !ok {
			return false, nil
		}
	}
	return true, nil
}

// policyGrantID names the permission of a pair for agents that expect a grant
// ID. It stays the same as long as the permission does.
func policyGrantID(networkID, from, to store.ID) store.ID {
	h := sha256.New()
	_, _ = h.Write([]byte("zedhub/policy-grant\x00"))
	for _, id := range []store.ID{networkID, from, to} {
		_, _ = h.Write(id[:])
	}
	id := store.ID(h.Sum(nil)[:16])
	id[6], id[8] = id[6]&0x0f|0x80, id[8]&0x3f|0x80 // UUID version 8
	return id
}

// checkPolicyCapacityTx keeps a network with a policy within the number of nodes
// that a policy can cover. One node more would take the netmap from all others.
func checkPolicyCapacityTx(ctx context.Context, tx *sql.Tx, networkID store.ID) error {
	head, err := policyHeadTx(ctx, tx, networkID)
	if err != nil || head == nil {
		return err
	}
	n, err := countActiveNodesTx(ctx, tx, networkID)
	if err == nil && n > policy.MaxNodes {
		return store.ErrPoolExhausted
	}
	return err
}

func countActiveNodesTx(ctx context.Context, tx *sql.Tx, networkID store.ID) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes WHERE network_id = ? AND state = 'active'`, networkID[:]).Scan(&n)
	return n, err
}

// convertedGrantsTx writes the echo grants as a policy. It refuses a grant of a
// node that takes no part now, because the policy could not name that node.
func convertedGrantsTx(ctx context.Context, tx *sql.Tx, networkID store.ID, nowUnix int64) (raw []byte, edges int, err error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT g.source_node_id, g.dest_node_id, (
		     SELECT COUNT(*) FROM nodes n
		     JOIN node_public_keys k ON k.network_id = n.network_id AND k.node_id = n.node_id AND k.superseded_at IS NULL
		     WHERE n.network_id = g.network_id AND n.node_id IN (g.source_node_id, g.dest_node_id)
		       AND n.state = 'active' AND k.expires_at - ? > ?)
		 FROM echo_grants g WHERE g.network_id = ? ORDER BY g.source_node_id, g.dest_node_id LIMIT ?`,
		store.KeyExpiryMarginSeconds, nowUnix, networkID[:], policy.MaxRules+1)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var list []policy.Edge
	for rows.Next() {
		var from, to []byte
		var live int
		if err := rows.Scan(&from, &to, &live); err != nil {
			return nil, 0, err
		}
		if live != 2 {
			return nil, 0, store.ErrLegacyNotConvertible
		}
		var e policy.Edge
		if e.From, err = bytesToID(from); err != nil {
			return nil, 0, err
		}
		if e.To, err = bytesToID(to); err != nil {
			return nil, 0, err
		}
		list = append(list, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	raw, err = policy.FromEchoGrants(list)
	if err != nil {
		return nil, 0, store.ErrLegacyNotConvertible
	}
	return raw, len(list), nil
}

func policyIssue(e policy.Error) store.PolicyIssue {
	return store.PolicyIssue{Code: string(e.Code), Pointer: e.Pointer, Offset: e.Offset}
}

func policyResults(p *policy.Policy) []store.PolicyTestResult {
	out := []store.PolicyTestResult{}
	for _, r := range p.Tests() {
		out = append(out, store.PolicyTestResult(r))
	}
	return out
}

type submittedPolicy struct {
	doc      *policy.Document
	tests    []store.PolicyTestResult
	head     *policyHead
	imported bool
	policy   *policy.Policy
	nodes    []policy.Node
}

// checkPolicyTx decides about a submitted policy. Publication runs it in its own
// write transaction, so nothing can change between the check and the change.
func checkPolicyTx(ctx context.Context, tx *sql.Tx, net *store.Network, raw []byte, nowUnix int64) (*submittedPolicy, error) {
	reject := func(err error, tests []store.PolicyTestResult) error {
		var e *policy.Error
		if errors.As(err, &e) {
			return &store.PolicyRejectedError{Issue: policyIssue(*e), Revision: net.PolicyRevision, Tests: tests}
		}
		return store.ErrInvalidInput
	}
	doc, err := policy.Parse(raw)
	if err != nil {
		return nil, reject(err, nil)
	}
	out := &submittedPolicy{doc: doc}
	if out.head, err = policyHeadTx(ctx, tx, net.NetworkID); err != nil {
		return nil, err
	}
	if out.head == nil {
		preview, edges, err := convertedGrantsTx(ctx, tx, net.NetworkID, nowUnix)
		if err != nil {
			return nil, err
		}
		if edges > 0 {
			want, err := policy.Parse(preview)
			if err != nil {
				return nil, store.ErrLegacyNotConvertible
			}
			if !reflect.DeepEqual(doc, want) {
				return nil, store.ErrLegacyPreview
			}
			out.imported = true
		}
	}
	n, err := countActiveNodesTx(ctx, tx, net.NetworkID)
	if err != nil {
		return nil, err
	}
	if n > policy.MaxNodes {
		return nil, reject(&policy.Error{Code: policy.CodeLimitExceeded, Offset: -1}, nil)
	}
	facts, err := policyFactsTx(ctx, tx, net, doc, &nowUnix)
	if err != nil {
		return nil, err
	}
	p, err := policy.Check(doc, facts)
	if p != nil {
		out.tests = policyResults(p)
	}
	if err != nil {
		if errors.Is(err, policy.ErrFacts) {
			return nil, store.ErrStorage
		}
		return nil, reject(err, out.tests)
	}
	if p.OversizedViews() > 0 {
		return nil, reject(&policy.Error{Code: policy.CodeLimitExceeded, Pointer: "/allow", Offset: -1}, nil)
	}
	out.policy, out.nodes = p, facts.Nodes
	return out, nil
}

type olderNodes struct{ unfiltered, unrouted, exitless []store.ID }

// olderNodesTx lists the nodes whose last session was too old for what the policy
// gives them. Unfiltered nodes get no peer, because their rules need the filter of
// protocol 1.2 (ADR-202, ADR-211). Unrouted and exitless nodes only lack their subnet
// routes or exit nodes (ADR-214, ADR-216). It applies the conditions of the netmap compiler.
func olderNodesTx(ctx context.Context, tx *sql.Tx, networkID store.ID, p *policy.Policy, nodes []policy.Node) (out olderNodes, err error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT node_id, netmap_filter, netmap_routes, netmap_exits FROM nodes
		 WHERE network_id = ? AND state = 'active' AND (netmap_filter = 0 OR netmap_routes = 0 OR netmap_exits = 0)`, networkID[:])
	if err != nil {
		return olderNodes{}, err
	}
	defer func() { _ = rows.Close() }()
	old := map[store.ID]store.NetmapContents{}
	for rows.Next() {
		var raw []byte
		var has store.NetmapContents
		if err := rows.Scan(&raw, &has.Filter, &has.Routes, &has.Exits); err != nil {
			return olderNodes{}, err
		}
		id, err := bytesToID(raw)
		if err != nil {
			return olderNodes{}, err
		}
		old[id] = has
	}
	if err := rows.Err(); err != nil {
		return olderNodes{}, err
	}
	for i := range nodes { // At most policy.MaxNodes, ordered by ID.
		id := nodes[i].ID
		has, ok := old[id]
		if !ok {
			continue
		}
		v, err := p.View(id)
		if errors.Is(err, policy.ErrViewTooLarge) {
			continue // Empty on every version, and a warning already.
		}
		if err != nil {
			return olderNodes{}, store.ErrStorage
		}
		if !has.Filter && !v.EchoOnly() {
			out.unfiltered = append(out.unfiltered, id)
		}
		if !has.Routes && len(v.RoutesIn)+len(v.RoutesOut) > 0 {
			out.unrouted = append(out.unrouted, id)
		}
		if !has.Exits && len(v.ExitsIn)+len(v.ExitsOut) > 0 {
			out.exitless = append(out.exitless, id)
		}
	}
	return out, nil
}

// policyWarnings lists what the policy in force names in vain and which tests fail.
func policyWarnings(p *policy.Policy, limit int) (list []store.PolicyIssue, count int) {
	all := p.Warnings()
	if p.OversizedViews() > 0 {
		all = append(all, policy.Error{Code: policy.CodeLimitExceeded, Pointer: "/allow", Offset: -1})
	}
	for _, w := range all[:min(len(all), limit)] {
		list = append(list, policyIssue(w))
	}
	return list, len(all)
}

func readPolicyTx(ctx context.Context, tx *sql.Tx, networkID store.ID, nowUnix int64) (*store.PolicyStatus, error) {
	net, err := getNetworkTx(ctx, tx, networkID)
	if err != nil {
		return nil, err
	}
	out := &store.PolicyStatus{NetworkID: networkID, Revision: net.PolicyRevision}
	head, p, nodes, err := appliedPolicyTx(ctx, tx, net, &nowUnix, true)
	if err != nil {
		return nil, err
	}
	if head == nil {
		out.Document, _, err = convertedGrantsTx(ctx, tx, networkID, nowUnix)
		return out, err
	}
	out.Active, out.DocumentRevision, out.Document = true, head.revision, head.raw
	out.Warnings, out.WarningCount = policyWarnings(p, store.MaxPolicyWarnings)
	older, err := olderNodesTx(ctx, tx, networkID, p, nodes)
	if err != nil {
		return nil, err
	}
	out.UnfilteredNodes, out.UnroutedNodes, out.ExitlessNodes = older.unfiltered, older.unrouted, older.exitless
	return out, nil
}

func (s *Store) ReadPolicy(ctx context.Context, networkID store.ID, nowUnix int64) (*store.PolicyStatus, error) {
	var out *store.PolicyStatus
	err := s.withReadTx(ctx, "read policy", func(tx *sql.Tx) (err error) {
		out, err = readPolicyTx(ctx, tx, networkID, nowUnix)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) CheckPolicy(ctx context.Context, networkID store.ID, document []byte, nowUnix int64) (*store.PolicyCheck, error) {
	var out *store.PolicyCheck
	err := s.withReadTx(ctx, "check policy", func(tx *sql.Tx) error {
		net, err := getNetworkTx(ctx, tx, networkID)
		if err != nil {
			return err
		}
		c, err := checkPolicyTx(ctx, tx, net, document, nowUnix)
		if err != nil {
			return err
		}
		older, err := olderNodesTx(ctx, tx, networkID, c.policy, c.nodes)
		if err != nil {
			return err
		}
		out = &store.PolicyCheck{
			Revision:        net.PolicyRevision,
			Tests:           c.tests,
			UnfilteredNodes: older.unfiltered,
			UnroutedNodes:   older.unrouted,
			ExitlessNodes:   older.exitless,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) PublishPolicy(ctx context.Context, params store.PublishPolicyParams) (*store.PolicyStatus, error) {
	if params.NetworkID.IsZero() || params.DocumentID.IsZero() || params.UserID.IsZero() || params.Actor == "" {
		return nil, fmt.Errorf("%w: invalid policy parameters", store.ErrInvalidInput)
	}
	var out *store.PolicyStatus
	err := s.withWriteTx(ctx, "publish policy", func(tx *sql.Tx) error {
		net, err := getNetworkTx(ctx, tx, params.NetworkID)
		if err != nil {
			return err
		}
		c, err := checkPolicyTx(ctx, tx, net, params.Document, params.NowUnix)
		if err != nil {
			return err
		}
		if c.head == nil || !bytes.Equal(c.head.raw, params.Document) {
			if err := s.insertPolicyTx(ctx, tx, net, c, params); err != nil {
				return err
			}
		}
		out, err = readPolicyTx(ctx, tx, params.NetworkID, params.NowUnix)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) insertPolicyTx(ctx context.Context, tx *sql.Tx, net *store.Network, c *submittedPolicy, params store.PublishPolicyParams) error {
	revision, err := s.incrementPolicyRevision(ctx, tx, net.NetworkID, params.NowUnix)
	if err != nil {
		return err
	}
	action, origin := store.AuditActionPolicyPublish, "publish"
	if c.imported {
		action, origin = store.AuditActionPolicyImport, "echoImport"
	}
	if err := s.checkFault("policy_insert"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO policy_revisions (document_id, network_id, revision, schema_version, document, created_by, created_at, origin)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		params.DocumentID[:], net.NetworkID[:], int64(revision), c.doc.Version, string(params.Document), // #nosec G115 -- incrementPolicyRevision keeps it within int64.
		params.UserID[:], params.NowUnix, origin,
	); err != nil {
		return err
	}
	if err := s.checkFault("policy_head"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE networks SET policy_document_id = ? WHERE network_id = ?`,
		params.DocumentID[:], net.NetworkID[:]); err != nil {
		return err
	}
	meta, err := json.Marshal(map[string]any{
		"previousRevision": net.PolicyRevision, "revision": revision, "schemaVersion": c.doc.Version,
		"ruleCount": len(c.doc.Allow), "testCount": len(c.doc.Tests),
	})
	if err != nil {
		return store.ErrStorage
	}
	if err := s.insertAuditEvent(ctx, tx, &net.NetworkID, store.AuditInput{
		Actor: params.Actor, Action: action, TargetType: "policy", TargetID: &params.DocumentID,
		Outcome: "success", MetadataJSON: string(meta), OccurredAt: params.NowUnix,
	}); err != nil {
		return err
	}
	_, err = s.insertOutboxEvent(ctx, tx, net.NetworkID, revision, nil, store.PolicyUpdatedChangeKind, params.NowUnix)
	return err
}

// addPolicyWarnings notes in the audit event of a node change what the policy now
// names in vain. It never returns an error: a removal must not wait for a policy
// that cannot be read (ADR-197).
func addPolicyWarnings(ctx context.Context, tx *sql.Tx, networkID store.ID, in store.AuditInput, nowUnix int64) store.AuditInput {
	note := map[string]any{}
	net, err := getNetworkTx(ctx, tx, networkID)
	var p *policy.Policy
	if err == nil {
		_, p, _, err = appliedPolicyTx(ctx, tx, net, &nowUnix, true)
	}
	switch {
	case err != nil:
		note["unavailable"] = true
	case p == nil:
		return in
	default:
		list, count := policyWarnings(p, store.MaxAuditPolicyWarnings)
		if count == 0 {
			return in
		}
		at := []string{}
		for _, w := range list {
			at = append(at, w.Pointer)
		}
		note["count"], note["pointers"] = count, at
	}
	meta := map[string]any{}
	if in.MetadataJSON != "" && json.Unmarshal([]byte(in.MetadataJSON), &meta) != nil {
		return in
	}
	if meta == nil { // The text was "null".
		meta = map[string]any{}
	}
	meta["policyWarnings"] = note
	if body, err := json.Marshal(meta); err == nil {
		in.MetadataJSON = string(body)
	}
	return in
}

// ListPolicyVersions lists the published policies from the oldest on.
func (s *Store) ListPolicyVersions(ctx context.Context, networkID store.ID, req store.PageRequest) (*store.Page[store.PolicyVersion], error) {
	if networkID.IsZero() {
		return nil, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	limit := req.NormalizeLimit()
	var after int64
	if req.Cursor != "" {
		var err error
		if after, _, err = decodeTimeIDCursor(req.Cursor); err != nil {
			return nil, err
		}
	}
	page := &store.Page[store.PolicyVersion]{}
	err := s.withReadTx(ctx, "list policy versions", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT r.document_id, r.revision, r.schema_version, r.created_by, r.created_at, r.origin,
			        r.document_id IS n.policy_document_id
			 FROM policy_revisions r JOIN networks n ON n.network_id = r.network_id
			 WHERE r.network_id = ? AND r.revision > ? ORDER BY r.revision LIMIT ?`, networkID[:], after, limit+1)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var idB, userB []byte
			var revision int64
			var v store.PolicyVersion
			if err := rows.Scan(&idB, &revision, &v.SchemaVersion, &userB, &v.CreatedAt, &v.Origin, &v.Current); err != nil {
				return err
			}
			if revision <= 0 {
				return store.ErrStorage
			}
			v.Revision = uint64(revision)
			if v.DocumentID, err = bytesToID(idB); err != nil {
				return err
			}
			if v.CreatedBy, err = bytesToID(userB); err != nil {
				return err
			}
			page.Items = append(page.Items, v)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(page.Items) > limit {
			last := page.Items[limit-1]
			page.NextCursor = encodeTimeIDCursor(int64(last.Revision), last.DocumentID) // #nosec G115 -- read from an int64 above.
			page.Items = page.Items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return page, nil
}
