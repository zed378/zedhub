package httpapi

import (
	"net/http"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
)

// changed lists the names of the changed fields for an audit event.
func changed(fields map[string]bool) []string {
	out := []string{}
	for name, is := range fields {
		if is {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// userView leaves out the lower fields unless the caller is an owner (ADR-198).
type userView struct {
	UserID                 string `json:"userId"`
	Username               string `json:"username"`
	DisplayName            string `json:"displayName"`
	State                  string `json:"state"`
	CreatedAt              string `json:"createdAt,omitempty"`
	UpdatedAt              string `json:"updatedAt,omitempty"`
	TOTPEnrolled           *bool  `json:"totpEnrolled,omitempty"`
	RemainingRecoveryCodes *int   `json:"remainingRecoveryCodes,omitempty"`
}

func viewUser(p *store.Principal, full bool) userView {
	v := userView{UserID: p.User.UserID.String(), Username: p.User.Username, DisplayName: p.User.DisplayName, State: string(p.User.State)}
	if full {
		v.CreatedAt, v.UpdatedAt = timestamp(p.User.CreatedAt), timestamp(p.User.UpdatedAt)
		v.TOTPEnrolled, v.RemainingRecoveryCodes = &p.TOTPEnabled, &p.RemainingRecoveryCodes
	}
	return v
}

func writeUser(req *request, status int, p *store.Principal) error {
	full := req.principal.IsOwner()
	if full {
		req.w.Header().Set("ETag", etag(p.User.Tag()))
	}
	writeJSON(req.w, status, viewUser(p, full))
	return nil
}

func (a *API) listUsers(req *request) error {
	q, err := a.query(req, true)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{NetworkID: q.networkID, AnyNetwork: true}).ListUsers(req.r.Context(), q.networkID, q.page)
	if err != nil {
		return err
	}
	full := req.principal.IsOwner()
	return writeList(a, req, q, page, func(p *store.Principal) userView { return viewUser(p, full) })
}

type grantInput struct {
	Role      string  `json:"role"`
	NetworkID *string `json:"networkId"`
}

func (in grantInput) grant() (store.RoleGrant, error) {
	g := store.RoleGrant{Role: store.Role(in.Role)}
	if in.NetworkID != nil {
		id, err := parseID(*in.NetworkID, errBadRequest)
		if err != nil {
			return g, err
		}
		g.NetworkID = &id
	}
	return g, g.Validate()
}

func (a *API) createUser(req *request) error {
	var in struct {
		Username    string       `json:"username"`
		DisplayName string       `json:"displayName"`
		Password    string       `json:"password"`
		Grants      []grantInput `json:"grants"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	pw := []byte(in.Password)
	defer clear(pw)
	// Hashing is expensive, so a caller without the right does not reach it.
	if !req.principal.Can(req.route.perm, nil, false) {
		return store.ErrForbidden
	}
	if err := store.ValidateUsername(in.Username); err != nil {
		return err
	}
	grants := make([]store.RoleGrant, 0, len(in.Grants))
	for _, g := range in.Grants {
		grant, err := g.grant()
		if err != nil {
			return err
		}
		grants = append(grants, grant)
	}
	hash, err := a.cfg.Auth.HashPassword(req.r.Context(), pw)
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	p, err := a.view(req, store.Access{Grants: grants}).CreateUser(req.r.Context(), store.CreateUserParams{
		UserID: id, Username: in.Username, DisplayName: in.DisplayName, PasswordHash: hash, Grants: grants, NowUnix: a.now(),
		Audit: a.audit(req, store.AuditActionUserCreate, "user", id, nil),
	})
	if err != nil {
		return err
	}
	return writeUser(req, http.StatusCreated, p)
}

// loadUser reads the account of the path with the permission of the route.
func (a *API) loadUser(req *request, anyNetwork bool) (*store.Principal, error) {
	id, err := pathID(req, "user")
	if err != nil {
		return nil, err
	}
	return a.view(req, store.Access{UserID: &id, AnyNetwork: anyNetwork}).GetPrincipal(req.r.Context(), id)
}

func (a *API) getUser(req *request) error {
	p, err := a.loadUser(req, true)
	if err != nil {
		return err
	}
	return writeUser(req, http.StatusOK, p)
}

// updateUser makes one kind of change in a request, because each has its own
// effect on the sessions of the account.
func (a *API) updateUser(req *request) error {
	p, err := a.loadUser(req, false)
	if err != nil {
		return err
	}
	tag, err := expect(req, p.User.Tag())
	if err != nil {
		return err
	}
	var in struct {
		DisplayName *string `json:"displayName"`
		State       *string `json:"state"`
		Password    *string `json:"password"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	ctx, id := req.r.Context(), p.User.UserID
	repo := a.view(req, store.Access{UserID: &id, IfMatch: tag})
	switch {
	case in.DisplayName != nil && in.State == nil && in.Password == nil:
		if *in.DisplayName != p.User.DisplayName {
			p, err = repo.UpdateUser(ctx, store.UpdateUserParams{UserID: id, DisplayName: *in.DisplayName, NowUnix: a.now(),
				Audit: a.audit(req, store.AuditActionUserUpdate, "user", id, map[string]any{"changed": []string{"displayName"}})})
		}
	case in.State != nil && in.DisplayName == nil && in.Password == nil:
		action := map[string]string{"active": store.AuditActionUserEnable, "disabled": store.AuditActionUserDisable}[*in.State]
		if action == "" {
			return errBadRequest
		}
		p, err = repo.SetUserState(ctx, store.SetUserStateParams{UserID: id, State: store.UserState(*in.State), NowUnix: a.now(),
			Audit: a.audit(req, action, "user", id, nil)})
	case in.Password != nil && in.DisplayName == nil && in.State == nil:
		pw := []byte(*in.Password)
		defer clear(pw)
		// A stolen session must not be enough to take over its own account.
		if id == req.principal.User.UserID {
			return errOwnPassword
		}
		var hash string
		if hash, err = a.cfg.Auth.HashPassword(ctx, pw); err != nil {
			return err
		}
		if err = repo.SetPassword(ctx, store.SetPasswordParams{UserID: id, PasswordHash: hash, NowUnix: a.now(),
			Audit: a.audit(req, store.AuditActionUserPasswordReset, "user", id, nil)}); err == nil {
			p, err = a.view(req, store.Access{UserID: &id}).GetPrincipal(ctx, id)
		}
	default:
		return errBadRequest
	}
	if err != nil {
		return err
	}
	return writeUser(req, http.StatusOK, p)
}

func (a *API) deleteUser(req *request) error {
	p, err := a.loadUser(req, false)
	if err != nil {
		return err
	}
	tag, err := expect(req, p.User.Tag())
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	id := p.User.UserID
	if _, err := a.view(req, store.Access{UserID: &id, IfMatch: tag}).SetUserState(req.r.Context(), store.SetUserStateParams{
		UserID: id, State: store.UserStateDeleted, NowUnix: a.now(), Audit: a.audit(req, store.AuditActionUserDelete, "user", id, nil),
	}); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}

type bindingView struct {
	BindingID string  `json:"bindingId"`
	UserID    string  `json:"userId"`
	Role      string  `json:"role"`
	NetworkID *string `json:"networkId"`
	CreatedAt string  `json:"createdAt"`
	ETag      string  `json:"etag"`
}

func viewBinding(b *store.RoleBinding) bindingView {
	v := bindingView{BindingID: b.BindingID.String(), UserID: b.UserID.String(), Role: string(b.Role), CreatedAt: timestamp(b.CreatedAt), ETag: etag(b.Tag())}
	if b.NetworkID != nil {
		id := b.NetworkID.String()
		v.NetworkID = &id
	}
	return v
}

func bindingMeta(userID store.ID, g store.RoleGrant) map[string]any {
	meta := map[string]any{"userId": userID.String(), "role": string(g.Role)}
	if g.NetworkID != nil {
		meta["networkId"] = g.NetworkID.String()
	}
	return meta
}

func (a *API) listRoleBindings(req *request) error {
	q, err := a.query(req, true)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{NetworkID: q.networkID, AnyNetwork: true}).ListRoleBindings(req.r.Context(), q.networkID, q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, viewBinding)
}

func (a *API) createRoleBinding(req *request) error {
	var in struct {
		UserID string `json:"userId"`
		grantInput
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	userID, err := parseID(in.UserID, errBadRequest)
	if err != nil {
		return err
	}
	g, err := in.grant()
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
	audit := a.audit(req, store.AuditActionRoleGrant, "role_binding", id, bindingMeta(userID, g))
	b, err := a.view(req, store.Access{NetworkID: g.NetworkID, UserID: &userID, Grants: []store.RoleGrant{g}, Replay: replay}).GrantRole(req.r.Context(), store.GrantRoleParams{
		BindingID: id, UserID: userID, Grant: g, CreatedBy: audit.Actor, NowUnix: a.now(), Audit: audit,
	})
	if earlier, ok := replayOf(err); ok {
		b, err = a.view(req, store.Access{BindingID: &earlier}).GetRoleBinding(req.r.Context(), earlier)
	}
	if err != nil {
		return err
	}
	req.w.Header().Set("ETag", etag(b.Tag()))
	writeJSON(req.w, http.StatusCreated, viewBinding(b))
	return nil
}

func (a *API) deleteRoleBinding(req *request) error {
	id, err := pathID(req, "binding")
	if err != nil {
		return err
	}
	b, err := a.view(req, store.Access{BindingID: &id}).GetRoleBinding(req.r.Context(), id)
	if err != nil {
		return err
	}
	tag, err := expect(req, b.Tag())
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	if err := a.view(req, store.Access{BindingID: &id, IfMatch: tag}).RevokeRole(req.r.Context(), store.RevokeRoleParams{
		BindingID: id, NowUnix: a.now(),
		Audit: a.audit(req, store.AuditActionRoleRevoke, "role_binding", id, bindingMeta(b.UserID, store.RoleGrant{Role: b.Role, NetworkID: b.NetworkID})),
	}); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}
