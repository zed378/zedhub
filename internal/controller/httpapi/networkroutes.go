package httpapi

import (
	"encoding/base64"
	"math"
	"net/http"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/dnsconf"
	"github.com/zed378/zedhub/internal/preauthkey"
)

type networkView struct {
	NetworkID        string `json:"networkId"`
	Name             string `json:"name"`
	IPv4Prefix       string `json:"ipv4Prefix"`
	IPv6ULAPrefix    string `json:"ipv6UlaPrefix"`
	RequireApproval  bool   `json:"requireApproval"`
	NodeKeyLifetimeS int64  `json:"nodeKeyLifetimeS"`
	CreatedAt        string `json:"createdAt"`
	UpdatedAt        string `json:"updatedAt"`
}

func viewNetwork(n *store.Network) networkView {
	return networkView{
		NetworkID: n.NetworkID.String(), Name: n.Name, IPv4Prefix: n.IPv4Prefix, IPv6ULAPrefix: n.IPv6ULAPrefix,
		RequireApproval: n.RequireApproval, NodeKeyLifetimeS: n.NodeKeyLifetimeS,
		CreatedAt: timestamp(n.CreatedAt), UpdatedAt: timestamp(n.UpdatedAt),
	}
}

func writeNetwork(req *request, status int, n *store.Network) error {
	req.w.Header().Set("ETag", etag(n.Tag()))
	writeJSON(req.w, status, viewNetwork(n))
	return nil
}

func checkLifetime(seconds int64) error {
	if seconds <= 0 || seconds > int64(math.MaxInt64/time.Second) {
		return errBadRequest
	}
	return nil
}

func (a *API) listNetworks(req *request) error {
	q, err := a.query(req, false)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{AnyNetwork: true}).ListNetworks(req.r.Context(), q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, viewNetwork)
}

func (a *API) createNetwork(req *request) error {
	in := struct {
		Name             string `json:"name"`
		IPv4Prefix       string `json:"ipv4Prefix"`
		RequireApproval  bool   `json:"requireApproval"`
		NodeKeyLifetimeS *int64 `json:"nodeKeyLifetimeS"`
	}{}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	lifetime := store.DefaultNodeKeyLifetimeSeconds
	if in.NodeKeyLifetimeS != nil {
		lifetime = *in.NodeKeyLifetimeS
	}
	if err := checkLifetime(lifetime); err != nil {
		return err
	}
	if err := store.ValidateName(in.Name); err != nil {
		return err
	}
	prefix, err := ipam.ValidateIPv4Prefix(in.IPv4Prefix)
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	replay, err := once(req, id)
	if err != nil {
		return err
	}
	ctx, repo := req.r.Context(), a.view(req, store.Access{Replay: replay})
	used, err := ipam.UsedULAPrefixes(ctx, repo)
	if err != nil {
		return err
	}
	ula, err := ipam.GenerateULA48(used)
	if err != nil {
		return err
	}
	n, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: id, Name: in.Name, IPv4Prefix: prefix.Canonical, IPv6ULAPrefix: ula,
		RequireApproval: in.RequireApproval, NodeKeyLifetimeS: lifetime, NowUnix: a.now(),
		Audit: a.audit(req, store.AuditActionNetworkCreate, "network", id, map[string]any{
			"ipv4Prefix": prefix.Canonical, "ipv6UlaPrefix": ula, "requireApproval": in.RequireApproval, "nodeKeyLifetimeS": lifetime,
		}),
	})
	if earlier, ok := replayOf(err); ok {
		n, err = a.view(req, store.Access{NetworkID: &earlier}).GetNetwork(ctx, earlier)
	}
	if err != nil {
		return err
	}
	return writeNetwork(req, http.StatusCreated, n)
}

// loadNetwork reads the network of the path with the permission of the route.
func (a *API) loadNetwork(req *request) (*store.Network, error) {
	id, err := pathID(req, "net")
	if err != nil {
		return nil, err
	}
	return a.view(req, store.Access{NetworkID: &id}).GetNetwork(req.r.Context(), id)
}

func (a *API) getNetwork(req *request) error {
	n, err := a.loadNetwork(req)
	if err != nil {
		return err
	}
	return writeNetwork(req, http.StatusOK, n)
}

func (a *API) updateNetwork(req *request) error {
	n, err := a.loadNetwork(req)
	if err != nil {
		return err
	}
	tag, err := expect(req, n.Tag())
	if err != nil {
		return err
	}
	var in struct {
		Name             opt[string] `json:"name"`
		IPv4Prefix       opt[string] `json:"ipv4Prefix"`
		RequireApproval  opt[bool]   `json:"requireApproval"`
		NodeKeyLifetimeS opt[int64]  `json:"nodeKeyLifetimeS"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	if !in.Name.Set && !in.IPv4Prefix.Set && !in.RequireApproval.Set && !in.NodeKeyLifetimeS.Set {
		return errBadRequest
	}
	next := *n
	in.Name.apply(&next.Name, &err)
	in.IPv4Prefix.apply(&next.IPv4Prefix, &err)
	in.RequireApproval.apply(&next.RequireApproval, &err)
	in.NodeKeyLifetimeS.apply(&next.NodeKeyLifetimeS, &err)
	if err != nil {
		return err
	}
	if err := checkLifetime(next.NodeKeyLifetimeS); err != nil {
		return err
	}
	if err := store.ValidateName(next.Name); err != nil {
		return err
	}
	prefix, err := ipam.ValidateIPv4Prefix(next.IPv4Prefix)
	if err != nil {
		return err
	}
	next.IPv4Prefix = prefix.Canonical
	if next == *n {
		return writeNetwork(req, http.StatusOK, n)
	}
	var reqApproval *bool
	if in.RequireApproval.Set {
		reqApproval = &next.RequireApproval
	}
	updated, err := a.view(req, store.Access{NetworkID: &n.NetworkID, IfMatch: tag}).UpdateNetwork(req.r.Context(), store.UpdateNetworkParams{
		NetworkID: n.NetworkID, Name: next.Name, IPv4Prefix: next.IPv4Prefix, RequireApproval: reqApproval,
		NodeKeyLifetimeS: next.NodeKeyLifetimeS, NowUnix: a.now(),
		Audit: a.audit(req, store.AuditActionNetworkUpdate, "network", n.NetworkID, map[string]any{"changed": changed(map[string]bool{
			"name": next.Name != n.Name, "ipv4Prefix": next.IPv4Prefix != n.IPv4Prefix,
			"requireApproval": next.RequireApproval != n.RequireApproval, "nodeKeyLifetimeS": next.NodeKeyLifetimeS != n.NodeKeyLifetimeS,
		})}),
	})
	if err != nil {
		return err
	}
	return writeNetwork(req, http.StatusOK, updated)
}

func (a *API) deleteNetwork(req *request) error {
	n, err := a.loadNetwork(req)
	if err != nil {
		return err
	}
	tag, err := expect(req, n.Tag())
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	if err := a.view(req, store.Access{NetworkID: &n.NetworkID, IfMatch: tag}).DeleteNetwork(req.r.Context(), store.DeleteNetworkParams{
		NetworkID: n.NetworkID, Audit: a.audit(req, store.AuditActionNetworkDelete, "network", n.NetworkID, nil),
	}); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}

type nodeView struct {
	NodeID       string  `json:"nodeId"`
	NetworkID    string  `json:"networkId"`
	Name         string  `json:"name"`
	DNSLabel     *string `json:"dnsLabel"`
	State        string  `json:"state"`
	IPv4         string  `json:"ipv4"`
	IPv6         string  `json:"ipv6"`
	KeyExpiresAt string  `json:"keyExpiresAt"`
	CreatedAt    string  `json:"createdAt"`
	// Connected is about the control stream, not about tunnels between nodes.
	Connected  bool    `json:"connected"`
	LastSeenAt *string `json:"lastSeenAt"`
	// Null for a node without an owner, which includes every node with tags.
	OwnerUserID   *string  `json:"ownerUserId"`
	TagIDs        []string `json:"tagIds"`
	MachinePubKey string   `json:"machinePubKey,omitempty"`
	NodePubKey    string   `json:"nodePubKey,omitempty"`
	DiscoPubKey   string   `json:"discoPubKey,omitempty"`
}

func (a *API) viewNode(n *store.NodeRecord) nodeView {
	v := nodeView{
		NodeID: n.Node.NodeID.String(), NetworkID: n.Node.NetworkID.String(), Name: n.Node.Name, State: string(n.Node.State),
		IPv4: netip.AddrFrom4(n.Allocation.IPv4).String(), IPv6: netip.AddrFrom16(n.Allocation.IPv6).String(),
		KeyExpiresAt: timestamp(n.ActiveKey.ExpiresAt), CreatedAt: timestamp(n.Node.CreatedAt), TagIDs: idStrings(n.TagIDs),
	}
	if dnsconf.ValidLabel(n.Node.Name) {
		label := n.Node.Name
		v.DNSLabel = &label
	}
	if n.Node.OwnerUserID != nil {
		id := n.Node.OwnerUserID.String()
		v.OwnerUserID = &id
	}
	connected, seen := a.cfg.Presence.Node(n.Node.NodeID)
	if connected {
		seen = a.cfg.Now()
	}
	v.Connected, v.LastSeenAt = connected, seenAt(seen)
	return v
}

// writeNode adds the public keys, which lists leave out.
func (a *API) writeNode(req *request, n *store.NodeRecord) error {
	v := a.viewNode(n)
	v.MachinePubKey = base64.StdEncoding.EncodeToString(n.Node.MachinePubKey[:])
	v.NodePubKey = base64.StdEncoding.EncodeToString(n.ActiveKey.NodePubKey[:])
	if k := n.ActiveKey.DiscoPubKey; k != nil {
		v.DiscoPubKey = base64.StdEncoding.EncodeToString(k[:])
	}
	writeJSON(req.w, http.StatusOK, v)
	return nil
}

func (a *API) listNodes(req *request) error {
	id, err := pathID(req, "net")
	if err != nil {
		return err
	}
	q, err := a.query(req, false, "state", "tag", "user")
	if err != nil {
		return err
	}
	if q.filters["state"] == "pending" {
		return a.listPendingNodes(req, id, q)
	}
	filter, err := nodeFilter(q)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{NetworkID: &id}).FilterNodes(req.r.Context(), id, filter, q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, a.viewNode)
}

// nodeAccess names the node of the path under its network.
func nodeAccess(req *request) (store.Access, error) {
	netID, err := pathID(req, "net")
	if err != nil {
		return store.Access{}, err
	}
	nodeID, err := pathID(req, "node")
	if err != nil {
		return store.Access{}, err
	}
	return store.Access{NetworkID: &netID, NodeID: &nodeID}, nil
}

func (a *API) getNode(req *request) error {
	at, err := nodeAccess(req)
	if err != nil {
		return err
	}
	n, err := a.view(req, at).GetNode(req.r.Context(), *at.NetworkID, *at.NodeID)
	if err != nil {
		return err
	}
	return a.writeNode(req, n)
}

// updateNode changes the name or the tags. The two need different rights and
// have their own audit events, so one request does not mix them.
func (a *API) updateNode(req *request) error {
	at, err := nodeAccess(req)
	if err != nil {
		return err
	}
	repo := a.view(req, at)
	n, err := repo.GetNode(req.r.Context(), *at.NetworkID, *at.NodeID)
	if err != nil {
		return err
	}
	var in struct {
		Name   opt[string]   `json:"name"`
		TagIDs opt[[]string] `json:"tagIds"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	if in.Name.Set == in.TagIDs.Set || in.Name.Null || in.TagIDs.Null {
		return errBadRequest
	}
	if in.TagIDs.Set {
		at.Also = []store.Permission{store.PermNodeTag}
		return a.setNodeTags(req, at, in.TagIDs.V)
	}
	if err := store.ValidateName(in.Name.V); err != nil {
		return err
	}
	if in.Name.V != n.Node.Name {
		n, err = repo.RenameNode(req.r.Context(), store.RenameNodeParams{
			NetworkID: *at.NetworkID, NodeID: *at.NodeID, Name: in.Name.V, NowUnix: a.now(),
			Audit: a.audit(req, store.AuditActionNodeRename, "node", *at.NodeID, nil),
		})
		if err != nil {
			return err
		}
	}
	return a.writeNode(req, n)
}

func (a *API) moveNode(req *request, to store.NodeState, action string) (*store.NodeRecord, error) {
	at, err := nodeAccess(req)
	if err != nil {
		return nil, err
	}
	if err := noBody(req); err != nil {
		return nil, err
	}
	plain := at
	if at.Replay, err = once(req, *at.NodeID); err != nil {
		return nil, err
	}
	n, err := a.view(req, at).TransitionNodeState(req.r.Context(), store.TransitionNodeStateParams{
		NetworkID: *at.NetworkID, NodeID: *at.NodeID, ToState: to, NowUnix: a.now(),
		Audit: a.audit(req, action, "node", *at.NodeID, map[string]any{"toState": string(to)}),
	})
	if _, ok := replayOf(err); ok {
		n, err = a.view(req, plain).GetNode(req.r.Context(), *at.NetworkID, *at.NodeID)
	}
	return n, err
}

func (a *API) disableNode(req *request) error {
	n, err := a.moveNode(req, store.NodeStateDisabled, store.AuditActionNodeDisable)
	if err != nil {
		return err
	}
	return a.writeNode(req, n)
}

func (a *API) enableNode(req *request) error {
	n, err := a.moveNode(req, store.NodeStateActive, store.AuditActionNodeEnable)
	if err != nil {
		return err
	}
	return a.writeNode(req, n)
}

func (a *API) expireNode(req *request) error {
	n, err := a.moveNode(req, store.NodeStateExpired, store.AuditActionNodeExpire)
	if err != nil {
		return err
	}
	return a.writeNode(req, n)
}

func (a *API) removeNode(req *request) error {
	if _, err := a.moveNode(req, store.NodeStateRemoved, store.AuditActionNodeRemove); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}

type preAuthKeyView struct {
	CredentialID string   `json:"credentialId"`
	NetworkID    string   `json:"networkId"`
	Reusable     bool     `json:"reusable"`
	UseCount     int64    `json:"useCount"`
	CreatedAt    string   `json:"createdAt"`
	ExpiresAt    string   `json:"expiresAt"`
	ConsumedAt   *string  `json:"consumedAt"`
	RevokedAt    *string  `json:"revokedAt"`
	TagIDs       []string `json:"tagIds"`
}

func viewPreAuthKey(c *store.PreAuthCredential) preAuthKeyView {
	return preAuthKeyView{
		CredentialID: c.CredentialID.String(), NetworkID: c.NetworkID.String(), Reusable: c.Reusable, UseCount: c.UseCount,
		CreatedAt: timestamp(c.CreatedAt), ExpiresAt: timestamp(c.ExpiresAt),
		ConsumedAt: optionalTimestamp(c.ConsumedAt), RevokedAt: optionalTimestamp(c.RevokedAt), TagIDs: idStrings(c.TagIDs),
	}
}

func (a *API) listPreAuthKeys(req *request) error {
	id, err := pathID(req, "net")
	if err != nil {
		return err
	}
	q, err := a.query(req, false)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{NetworkID: &id}).ListPreAuthCredentials(req.r.Context(), id, q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, viewPreAuthKey)
}

func (a *API) createPreAuthKey(req *request) error {
	net, err := a.loadNetwork(req)
	if err != nil {
		return err
	}
	var in struct {
		ExpiresInSeconds int64    `json:"expiresInSeconds"`
		Reusable         bool     `json:"reusable"`
		TagIDs           []string `json:"tagIds"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	if in.ExpiresInSeconds <= 0 || in.ExpiresInSeconds > store.MaxPreAuthLifetimeSeconds {
		return errBadRequest
	}
	tagIDs, err := parseTagIDs(in.TagIDs)
	if err != nil {
		return err
	}
	at := store.Access{NetworkID: &net.NetworkID}
	meta := map[string]any{"reusable": in.Reusable}
	if len(tagIDs) > 0 {
		at.Also, meta["tagIds"] = []store.Permission{store.PermNodeTag}, idStrings(tagIDs)
	}
	id, err := newID()
	if err != nil {
		return err
	}
	if at.Replay, err = once(req, id); err != nil {
		return err
	}
	key, err := preauthkey.Generate()
	if err != nil {
		return err
	}
	wire := []byte(key.WireValue())
	defer clear(wire)
	pepper, _ := a.cfg.Pepper.Bytes()
	defer clear(pepper[:])
	salt, lookup, verifier, err := store.NewPreAuthVerifierMaterial(pepper, wire)
	if err != nil {
		return err
	}
	now := a.now()
	meta["expiresAt"] = now + in.ExpiresInSeconds
	audit := a.audit(req, store.AuditActionPreAuthCreate, "preauth_credential", id, meta)
	c, err := a.view(req, at).CreatePreAuthCredential(req.r.Context(), store.CreatePreAuthCredentialParams{
		CredentialID: id, NetworkID: net.NetworkID, VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt: salt, LookupTag: lookup, Verifier: verifier, Reusable: in.Reusable,
		CreatedAt: now, ExpiresAt: now + in.ExpiresInSeconds, CreatedBy: audit.Actor, TagIDs: tagIDs, Audit: audit,
	})
	out := struct {
		preAuthKeyView
		Secret  string          `json:"secret,omitempty"`
		Problem *ProblemDetails `json:"problem,omitempty"`
	}{}
	if earlier, ok := replayOf(err); ok {
		if c, err = a.view(req, store.Access{NetworkID: &net.NetworkID}).GetPreAuthCredential(req.r.Context(), net.NetworkID, earlier); err == nil {
			out.Problem = secretDelivered
		}
	} else if err == nil {
		out.Secret = string(wire)
	}
	if err != nil {
		return err
	}
	out.preAuthKeyView = viewPreAuthKey(c)
	writeJSON(req.w, http.StatusCreated, out)
	return nil
}

func (a *API) revokePreAuthKey(req *request) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	id, err := pathID(req, "key")
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	if _, err := a.view(req, store.Access{NetworkID: &netID}).RevokePreAuthCredential(req.r.Context(), store.RevokePreAuthCredentialParams{
		NetworkID: netID, CredentialID: id, RevokedAt: a.now(), Audit: a.audit(req, store.AuditActionPreAuthRevoke, "preauth_credential", id, nil),
	}); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}
