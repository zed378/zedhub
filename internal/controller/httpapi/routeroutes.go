package httpapi

import (
	"context"
	"net/http"

	"github.com/zed378/zedhub/internal/controller/store"
)

type subnetRouteView struct {
	RouteID string `json:"routeId"`
	offerView
}

type exitView struct {
	ExitID string `json:"exitId"`
	offerView
}

// offerView is what subnet routes and exits have in common.
type offerView struct {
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
	return subnetRouteView{RouteID: r.RouteID.String(), offerView: viewOffer(r)}
}

func viewExit(r *store.ExitRoute) exitView {
	return exitView{ExitID: r.RouteID.String(), offerView: viewOffer(r)}
}

func viewOffer(r *store.SubnetRoute) offerView {
	family := "ipv4"
	if r.Family() == 6 {
		family = "ipv6"
	}
	v := offerView{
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

// offerKind tells the handlers apart that subnet routes and exits share.
type offerKind struct {
	param, target string
	list          func(store.Repository, context.Context, store.ID, store.SubnetRouteFilter, store.PageRequest) (*store.Page[store.SubnetRoute], error)
	get           func(store.Repository, context.Context, store.ID, store.ID) (*store.SubnetRoute, error)
	view          func(*store.SubnetRoute) any
}

var (
	subnetRoutes = offerKind{"route", "subnet_route", store.Repository.ListSubnetRoutes, store.Repository.GetSubnetRoute,
		func(r *store.SubnetRoute) any { return viewSubnetRoute(r) }}
	exits = offerKind{"exit", "exit_route", store.Repository.ListExits, store.Repository.GetExit,
		func(r *store.SubnetRoute) any { return viewExit(r) }}
)

func (a *API) listSubnetRoutes(req *request) error { return a.listOffers(req, subnetRoutes) }
func (a *API) getSubnetRoute(req *request) error   { return a.getOffer(req, subnetRoutes) }
func (a *API) listExits(req *request) error        { return a.listOffers(req, exits) }
func (a *API) getExit(req *request) error          { return a.getOffer(req, exits) }

func (a *API) listOffers(req *request, kind offerKind) error {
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
	page, err := kind.list(a.view(req, store.Access{NetworkID: &netID}), req.r.Context(), netID, filter, q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, kind.view)
}

func (a *API) getOffer(req *request, kind offerKind) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	plain := store.Access{NetworkID: &netID}
	if _, err := a.view(req, plain).GetNetwork(req.r.Context(), netID); err != nil {
		return err
	}
	routeID, err := pathID(req, kind.param)
	if err != nil {
		return err
	}
	r, err := kind.get(a.view(req, plain), req.r.Context(), netID, routeID)
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, kind.view(r))
	return nil
}

func (a *API) decideOffer(req *request, kind offerKind, action string, run func(store.Repository, context.Context, store.SubnetRouteActionParams) (*store.SubnetRoute, error)) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	plain := store.Access{NetworkID: &netID}
	if _, err := a.view(req, plain).GetNetwork(req.r.Context(), netID); err != nil {
		return err
	}
	routeID, err := pathID(req, kind.param)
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
	r, err := run(a.view(req, at), req.r.Context(), store.SubnetRouteActionParams{
		NetworkID: netID,
		RouteID:   routeID,
		ActorID:   req.principal.User.UserID,
		NowUnix:   a.now(),
		Audit:     a.audit(req, action, kind.target, routeID, nil),
	})
	if earlier, ok := replayOf(err); ok {
		r, err = kind.get(a.view(req, plain), req.r.Context(), netID, earlier)
	}
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, kind.view(r))
	return nil
}

func (a *API) approveSubnetRoute(req *request) error {
	return a.decideOffer(req, subnetRoutes, store.AuditActionRouteApprove, store.Repository.ApproveSubnetRoute)
}

func (a *API) revokeSubnetRoute(req *request) error {
	return a.decideOffer(req, subnetRoutes, store.AuditActionRouteRevoke, store.Repository.RevokeSubnetRoute)
}

func (a *API) approveExit(req *request) error {
	return a.decideOffer(req, exits, store.AuditActionExitApprove, store.Repository.ApproveExit)
}

func (a *API) revokeExit(req *request) error {
	return a.decideOffer(req, exits, store.AuditActionExitRevoke, store.Repository.RevokeExit)
}
