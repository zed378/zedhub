package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/netip"

	"github.com/zed378/zedhub/internal/controller/store"
)

// relayView carries the lower fields only for an owner.
type relayView struct {
	RelayID        string `json:"relayId"`
	Name           string `json:"name"`
	Hostname       string `json:"hostname"`
	TLSServerName  string `json:"tlsServerName"`
	TCPPort        uint16 `json:"tcpPort"`
	UDPSTUNPort    uint16 `json:"udpStunPort"`
	IPv4Addr       string `json:"ipv4Addr,omitempty"`
	IPv6Addr       string `json:"ipv6Addr,omitempty"`
	IdentityPubKey string `json:"identityPubKey"`
	Enabled        bool   `json:"enabled"`
	// LastFetchedAt is the last time the relay read its state from this process.
	LastFetchedAt *string `json:"lastFetchedAt"`
	CreatedAt     string  `json:"createdAt,omitempty"`
	UpdatedAt     string  `json:"updatedAt,omitempty"`
	ETag          string  `json:"etag,omitempty"`
}

func (a *API) viewRelay(r *store.Relay, full bool) relayView {
	v := relayView{
		RelayID: r.RelayID.String(), Name: r.Name, Hostname: r.Hostname, TLSServerName: r.TLSServerName,
		TCPPort: r.TCPPort, UDPSTUNPort: r.UDPSTUNPort, Enabled: r.Enabled,
		// The form of the host command, so that an operator can compare the two.
		IdentityPubKey: base64.RawURLEncoding.EncodeToString(r.IdentityPubKey[:]),
	}
	v.LastFetchedAt = seenAt(a.cfg.Presence.RelayFetched(r.RelayID))
	if r.IPv4Addr != nil {
		v.IPv4Addr = netip.AddrFrom4(*r.IPv4Addr).String()
	}
	if r.IPv6Addr != nil {
		v.IPv6Addr = netip.AddrFrom16(*r.IPv6Addr).String()
	}
	if full {
		v.CreatedAt, v.UpdatedAt, v.ETag = timestamp(r.CreatedAt), timestamp(r.UpdatedAt), etag(r.Tag())
	}
	return v
}

func (a *API) writeRelay(req *request, status int, r *store.Relay) error {
	req.w.Header().Set("ETag", etag(r.Tag()))
	writeJSON(req.w, status, a.viewRelay(r, true))
	return nil
}

func parseRelayAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() || addr.String() != raw {
		return netip.Addr{}, errBadRequest
	}
	return addr, nil
}

// relayInput holds the settings of a relay. Null clears an address.
type relayInput struct {
	Name           opt[string] `json:"name"`
	Hostname       opt[string] `json:"hostname"`
	TLSServerName  opt[string] `json:"tlsServerName"`
	TCPPort        opt[uint16] `json:"tcpPort"`
	UDPSTUNPort    opt[uint16] `json:"udpStunPort"`
	IdentityPubKey opt[string] `json:"identityPubKey"`
	IPv4Addr       opt[string] `json:"ipv4Addr"`
	IPv6Addr       opt[string] `json:"ipv6Addr"`
}

// apply writes the sent fields into r. The store checks the values.
func (in relayInput) apply(r *store.Relay) error {
	var err error
	in.Name.apply(&r.Name, &err)
	in.Hostname.apply(&r.Hostname, &err)
	in.TLSServerName.apply(&r.TLSServerName, &err)
	in.TCPPort.apply(&r.TCPPort, &err)
	in.UDPSTUNPort.apply(&r.UDPSTUNPort, &err)
	if err != nil || in.IdentityPubKey.Null {
		return errBadRequest
	}
	if in.IdentityPubKey.Set {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(in.IdentityPubKey.V)
		if err != nil || len(raw) != len(r.IdentityPubKey) {
			return errBadRequest
		}
		r.IdentityPubKey = [32]byte(raw)
	}
	if in.IPv4Addr.Set {
		r.IPv4Addr = nil
		if !in.IPv4Addr.Null {
			addr, err := parseRelayAddr(in.IPv4Addr.V)
			if err != nil || !addr.Is4() {
				return errBadRequest
			}
			b := addr.As4()
			r.IPv4Addr = &b
		}
	}
	if in.IPv6Addr.Set {
		r.IPv6Addr = nil
		if !in.IPv6Addr.Null {
			addr, err := parseRelayAddr(in.IPv6Addr.V)
			if err != nil || !addr.Is6() {
				return errBadRequest
			}
			b := addr.As16()
			r.IPv6Addr = &b
		}
	}
	return nil
}

func (a *API) listRelays(req *request) error {
	q, err := a.query(req, false)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{}).ListRelays(req.r.Context(), store.ListRelaysRequest{PageRequest: q.page})
	if err != nil {
		return err
	}
	full := req.principal.IsOwner()
	return writeList(a, req, q, page, func(r *store.Relay) relayView { return a.viewRelay(r, full) })
}

func (a *API) createRelay(req *request) error {
	var in relayInput
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	var r store.Relay
	if err := in.apply(&r); err != nil {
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
	out, err := a.view(req, store.Access{Replay: replay}).AddRelay(req.r.Context(), store.CreateRelayParams{
		RelayID: id, Name: r.Name, Hostname: r.Hostname, TLSServerName: r.TLSServerName, TCPPort: r.TCPPort, UDPSTUNPort: r.UDPSTUNPort,
		IPv4Addr: r.IPv4Addr, IPv6Addr: r.IPv6Addr, IdentityPubKey: r.IdentityPubKey, NowUnix: a.now(),
		Audit: a.audit(req, store.AuditActionRelayAdd, "relay", id, nil),
	})
	if earlier, ok := replayOf(err); ok {
		out, err = a.readRelay(req, earlier)
	}
	if err != nil {
		return err
	}
	return a.writeRelay(req, http.StatusCreated, out)
}

// readRelay treats a removed relay as missing.
func (a *API) readRelay(req *request, id store.ID) (*store.Relay, error) {
	r, err := a.view(req, store.Access{RelayID: &id}).GetRelay(req.r.Context(), id)
	if err == nil && r.RemovedAt != nil {
		return nil, store.ErrNotFound
	}
	return r, err
}

func (a *API) loadRelay(req *request) (*store.Relay, *store.Tag, error) {
	id, err := pathID(req, "relay")
	if err != nil {
		return nil, nil, err
	}
	r, err := a.readRelay(req, id)
	if err != nil {
		return nil, nil, err
	}
	tag, err := expect(req, r.Tag())
	return r, tag, err
}

func (a *API) updateRelay(req *request) error {
	r, tag, err := a.loadRelay(req)
	if err != nil {
		return err
	}
	var in struct {
		relayInput
		Enabled opt[bool] `json:"enabled"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	settings := in.relayInput != relayInput{}
	if settings == in.Enabled.Set || in.Enabled.Null {
		return errBadRequest // Neither, or both at once.
	}
	ctx, repo := req.r.Context(), a.view(req, store.Access{RelayID: &r.RelayID, IfMatch: tag})
	if in.Enabled.Set {
		if in.Enabled.V == r.Enabled {
			return a.writeRelay(req, http.StatusOK, r)
		}
		change, action := repo.DisableRelay, store.AuditActionRelayDisable
		if in.Enabled.V {
			change, action = repo.EnableRelay, store.AuditActionRelayEnable
		}
		out, err := change(ctx, store.RelayStateParams{RelayID: r.RelayID, NowUnix: a.now(), Audit: a.audit(req, action, "relay", r.RelayID, nil)})
		if err != nil {
			return err
		}
		return a.writeRelay(req, http.StatusOK, out)
	}
	next := *r
	if err := in.apply(&next); err != nil {
		return err
	}
	if next.SameSettings(r) {
		return a.writeRelay(req, http.StatusOK, r)
	}
	out, err := repo.UpdateRelay(ctx, store.UpdateRelayParams{
		RelayID: r.RelayID, Expected: r, Name: next.Name, Hostname: next.Hostname, TLSServerName: next.TLSServerName,
		TCPPort: next.TCPPort, UDPSTUNPort: next.UDPSTUNPort, IPv4Addr: next.IPv4Addr, IPv6Addr: next.IPv6Addr,
		IdentityPubKey: next.IdentityPubKey, NowUnix: a.now(),
		Audit: a.audit(req, store.AuditActionRelayUpdate, "relay", r.RelayID, map[string]any{"changed": changed(map[string]bool{
			"name": in.Name.Set, "hostname": in.Hostname.Set, "tlsServerName": in.TLSServerName.Set, "tcpPort": in.TCPPort.Set,
			"udpStunPort": in.UDPSTUNPort.Set, "identityPubKey": in.IdentityPubKey.Set, "ipv4Addr": in.IPv4Addr.Set, "ipv6Addr": in.IPv6Addr.Set,
		})}),
	})
	if err != nil {
		return err
	}
	return a.writeRelay(req, http.StatusOK, out)
}

func (a *API) deleteRelay(req *request) error {
	r, tag, err := a.loadRelay(req)
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	if _, err := a.view(req, store.Access{RelayID: &r.RelayID, IfMatch: tag}).RemoveRelay(req.r.Context(), store.RelayStateParams{
		RelayID: r.RelayID, NowUnix: a.now(), Audit: a.audit(req, store.AuditActionRelayRemove, "relay", r.RelayID, nil),
	}); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}
