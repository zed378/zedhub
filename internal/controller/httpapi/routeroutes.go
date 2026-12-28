package httpapi

import (
	"net/http"

	"github.com/zed378/zedhub/internal/controller/store"
)

type subnetRouteView struct {
	RouteID      string  `json:"routeId"`
	NetworkID    string  `json:"networkId"`
	NodeID       string  `json:"nodeId"`
	Prefix       string  `json:"prefix"`
	Family       string  `json:"family"`
	State        string  `json:"state"`
	AdvertisedAt string  `json:"advertisedAt"`
	UpdatedAt    string  `json:"updatedAt"`
	ApprovedAt   *string `json:"approvedAt"`
	ApprovedBy   *string `json:"approvedBy"`
	RevokedAt    *string `json:"revokedAt"`
	RevokedBy    *string `json:"revokedBy"`
}

func viewSubnetRoute(r *store.SubnetRoute) subnetRouteView {
	family := "ipv4"
	if r.Family() == 6 {
		family = "ipv6"
	}
	v := subnetRouteView{
		RouteID:      r.RouteID.String(),
		NetworkID:    r.NetworkID.String(),
		NodeID:       r.NodeID.String(),
		Prefix:       r.Prefix.String(),
		Family:       family,
		State:        string(r.State),
		AdvertisedAt: timestamp(r.AdvertisedAt),
		UpdatedAt:    timestamp(r.UpdatedAt),
		ApprovedAt:   optionalTimestamp(r.ApprovedAt),
		RevokedAt:    optionalTimestamp(r.RevokedAt),
	}
	if r.ApprovedBy != nil {
		id := r.ApprovedBy.String()
		v.ApprovedBy = &id
	}
	if r.RevokedBy != nil {
		id := r.RevokedBy.String()
		v.RevokedBy = &id
	}
	return v
}

func (a *API) listSubnetRoutes(req *request) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	q, err := a.query(req, false, "state", "nodeId")
	if err != nil {
		return err
	}
	var filter store.SubnetRouteFilter
	if raw, ok := q.filters["state"]; ok {
		st := store.SubnetRouteState(raw)
		if !st.IsValid() {
			return errBadQuery
		}
		filter.State = &st
	}
	if raw, ok := q.filters["nodeId"]; ok {
		id, err := parseID(raw, errBadQuery)
		if err != nil {
			return err
		}
		filter.NodeID = &id
	}
	page, err := a.view(req, store.Access{NetworkID: &netID}).ListSubnetRoutes(req.r.Context(), netID, filter, q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, viewSubnetRoute)
}

func (a *API) getSubnetRoute(req *request) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	plain := store.Access{NetworkID: &netID}
	if _, err := a.view(req, plain).GetNetwork(req.r.Context(), netID); err != nil {
		return err
	}
	routeID, err := pathID(req, "route")
	if err != nil {
		return err
	}
	r, err := a.view(req, plain).GetSubnetRoute(req.r.Context(), netID, routeID)
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, viewSubnetRoute(r))
	return nil
}

func (a *API) routeAction(req *request, action string, run func(store.Repository, store.SubnetRouteActionParams) (*store.SubnetRoute, error)) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	plain := store.Access{NetworkID: &netID}
	if _, err := a.view(req, plain).GetNetwork(req.r.Context(), netID); err != nil {
		return err
	}
	routeID, err := pathID(req, "route")
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	at := plain
	if at.Replay, err = once(req, routeID); err != nil {
		return err
	}
	r, err := run(a.view(req, at), store.SubnetRouteActionParams{
		NetworkID: netID,
		RouteID:   routeID,
		ActorID:   req.principal.User.UserID,
		NowUnix:   a.now(),
		Audit:     a.audit(req, action, "subnet_route", routeID, nil),
	})
	if earlier, ok := replayOf(err); ok {
		r, err = a.view(req, plain).GetSubnetRoute(req.r.Context(), netID, earlier)
	}
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, viewSubnetRoute(r))
	return nil
}

func (a *API) approveSubnetRoute(req *request) error {
	return a.routeAction(req, store.AuditActionRouteApprove, func(repo store.Repository, p store.SubnetRouteActionParams) (*store.SubnetRoute, error) {
		return repo.ApproveSubnetRoute(req.r.Context(), p)
	})
}

func (a *API) revokeSubnetRoute(req *request) error {
	return a.routeAction(req, store.AuditActionRouteRevoke, func(repo store.Repository, p store.SubnetRouteActionParams) (*store.SubnetRoute, error) {
		return repo.RevokeSubnetRoute(req.r.Context(), p)
	})
}
