package httpapi

import (
	"net/http"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/dnsconf"
)

// maxDNSBody fits MaxSplitRoutes full entries including JSON whitespace (initial value).
const maxDNSBody = 24 << 10

type dnsSettingsView struct {
	BaseDomain string  `json:"baseDomain"`
	UpdatedAt  *string `json:"updatedAt"`
}

type networkDNSView struct {
	NetworkID     string          `json:"networkId"`
	Enabled       bool            `json:"enabled"`
	BaseDomain    string          `json:"baseDomain"`
	NetworkDomain *string         `json:"networkDomain"`
	SplitRoutes   []dnsconf.Route `json:"splitRoutes"`
	UpdatedAt     *string         `json:"updatedAt"`
}

func dnsTimestamp(unix int64) *string {
	if unix == 0 {
		return nil
	}
	s := timestamp(unix)
	return &s
}

func writeDNSSettings(req *request, d *store.DNSSettings) error {
	req.w.Header().Set("ETag", etag(d.Tag()))
	writeJSON(req.w, http.StatusOK, dnsSettingsView{
		BaseDomain: d.BaseDomain,
		UpdatedAt:  dnsTimestamp(d.UpdatedAt),
	})
	return nil
}

func viewNetworkDNS(d *store.NetworkDNS) networkDNSView {
	routes := d.SplitRoutes
	if routes == nil {
		routes = []dnsconf.Route{}
	}
	v := networkDNSView{
		NetworkID:   d.NetworkID.String(),
		Enabled:     d.Enabled,
		BaseDomain:  d.BaseDomain,
		SplitRoutes: routes,
		UpdatedAt:   dnsTimestamp(d.UpdatedAt),
	}
	if dnsconf.ValidLabel(d.NetworkName) {
		domain := d.NetworkName + "." + d.BaseDomain
		v.NetworkDomain = &domain
	}
	return v
}

func writeNetworkDNS(req *request, d *store.NetworkDNS) error {
	req.w.Header().Set("ETag", etag(d.Tag()))
	writeJSON(req.w, http.StatusOK, viewNetworkDNS(d))
	return nil
}

func sameRoutes(a, b []dnsconf.Route) bool {
	return slices.EqualFunc(a, b, func(x, y dnsconf.Route) bool {
		return x.Domain == y.Domain && slices.Equal(x.Servers, y.Servers)
	})
}

func (a *API) loadNetworkDNS(req *request) (*store.NetworkDNS, error) {
	id, err := pathID(req, "net")
	if err != nil {
		return nil, err
	}
	return a.view(req, store.Access{NetworkID: &id}).GetNetworkDNS(req.r.Context(), id)
}

func (a *API) getNetworkDNS(req *request) error {
	d, err := a.loadNetworkDNS(req)
	if err != nil {
		return err
	}
	return writeNetworkDNS(req, d)
}

func (a *API) putNetworkDNS(req *request) error {
	d, err := a.loadNetworkDNS(req)
	if err != nil {
		return err
	}
	tag, err := expect(req, d.Tag())
	if err != nil {
		return err
	}
	var in struct {
		Enabled     opt[bool]            `json:"enabled"`
		SplitRoutes opt[[]dnsconf.Route] `json:"splitRoutes"`
	}
	if err := decode(req, maxDNSBody, &in); err != nil {
		return err
	}
	if !in.Enabled.Set || in.Enabled.Null || !in.SplitRoutes.Set || in.SplitRoutes.Null {
		return errBadRequest
	}
	routes, err := dnsconf.NormalizeRoutes(d.BaseDomain, in.SplitRoutes.V)
	if err != nil {
		return err
	}
	if in.Enabled.V == d.Enabled && sameRoutes(routes, d.SplitRoutes) {
		return writeNetworkDNS(req, d)
	}
	updated, err := a.view(req, store.Access{NetworkID: &d.NetworkID, DNS: true, IfMatch: tag}).PutNetworkDNS(req.r.Context(), store.PutNetworkDNSParams{
		NetworkID:   d.NetworkID,
		Enabled:     in.Enabled.V,
		SplitRoutes: routes,
		NowUnix:     a.now(),
		Audit: a.audit(req, store.AuditActionNetworkDNSUpdate, "network", d.NetworkID, map[string]any{
			"enabledBefore":    d.Enabled,
			"enabledAfter":     in.Enabled.V,
			"routeCountBefore": len(d.SplitRoutes),
			"routeCountAfter":  len(routes),
		}),
	})
	if err != nil {
		return err
	}
	return writeNetworkDNS(req, updated)
}

func (a *API) getDNSSettings(req *request) error {
	d, err := a.view(req, store.Access{}).GetDNSSettings(req.r.Context())
	if err != nil {
		return err
	}
	return writeDNSSettings(req, d)
}

func (a *API) putDNSSettings(req *request) error {
	d, err := a.view(req, store.Access{DNS: true}).GetDNSSettings(req.r.Context())
	if err != nil {
		return err
	}
	tag, err := expect(req, d.Tag())
	if err != nil {
		return err
	}
	var in struct {
		BaseDomain opt[string] `json:"baseDomain"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	if !in.BaseDomain.Set || in.BaseDomain.Null {
		return errBadRequest
	}
	if err := dnsconf.ValidateBaseDomain(in.BaseDomain.V); err != nil {
		return err
	}
	if in.BaseDomain.V == d.BaseDomain {
		return writeDNSSettings(req, d)
	}
	updated, err := a.view(req, store.Access{DNS: true, IfMatch: tag}).UpdateDNSSettings(req.r.Context(), store.UpdateDNSSettingsParams{
		BaseDomain: in.BaseDomain.V,
		NowUnix:    a.now(),
		Audit: a.audit(req, store.AuditActionDNSSettingsUpdate, "dns_settings", store.ID{}, map[string]any{
			"baseDomainBefore": d.BaseDomain,
			"baseDomainAfter":  in.BaseDomain.V,
		}),
	})
	if err != nil {
		return err
	}
	return writeDNSSettings(req, updated)
}
