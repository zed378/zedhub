package httpapi

import (
	"net/http"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

// routes is the full list of what the API serves. A route of a later card is
// not listed, so it answers like any unknown path.
func (a *API) routes() []route {
	login := func(path string, h func(*request) error) route {
		return route{method: http.MethodPost, path: path, access: AccessLogin, handler: h}
	}
	own := func(method, path string, h func(*request) error) route {
		return route{method: method, path: path, access: AccessSession, handler: h}
	}
	role := func(method, path string, perm store.Permission, h func(*request) error) route {
		return route{method: method, path: path, access: AccessRole, perm: perm, handler: h}
	}
	list := func(path string, perm store.Permission, h func(*request) error) route {
		return route{method: http.MethodGet, path: path, access: AccessRole, perm: perm, handler: h, list: true}
	}
	retry := func(path string, perm store.Permission, h func(*request) error) route {
		return route{method: http.MethodPost, path: path, access: AccessRole, perm: perm, handler: h, retry: true}
	}
	tokens := func(method, path string, h func(*request) error) route {
		return route{method: method, path: path, access: AccessRole, perm: store.PermTokenManage, handler: h, sessionOnly: true}
	}
	listTokens := tokens(http.MethodGet, "/api-tokens", a.listTokens)
	listTokens.list = true
	const network, node, routePath, exitPath = "/networks/{net}", "/networks/{net}/nodes/{node}", "/networks/{net}/routes/{route}", "/networks/{net}/exits/{exit}"
	return []route{
		login("/auth/login", a.login),
		login("/auth/totp", a.loginCode),
		login("/auth/enroll", a.loginEnroll),
		login("/auth/enroll/confirm", a.loginEnrollConfirm),
		own(http.MethodPost, logoutPath, a.logout),
		own(http.MethodGet, "/me", a.me),
		own(http.MethodPost, "/me/password", a.changePassword),
		own(http.MethodPost, "/me/totp", a.enroll),
		own(http.MethodPost, "/me/totp/confirm", a.enrollConfirm),
		own(http.MethodPost, "/me/recovery-codes", a.rotateRecoveryCodes),
		own(http.MethodPost, "/enrollments/lookup", a.lookupJoinRequest),
		own(http.MethodPost, "/enrollments/confirm", a.confirmJoinRequest),

		list("/networks", store.PermNetworkRead, a.listNetworks),
		retry("/networks", store.PermNetworkCreate, a.createNetwork),
		role(http.MethodGet, network, store.PermNetworkRead, a.getNetwork),
		role(http.MethodPatch, network, store.PermNetworkUpdate, a.updateNetwork),
		role(http.MethodDelete, network, store.PermNetworkDelete, a.deleteNetwork),
		role(http.MethodGet, network+"/dns", store.PermNetworkRead, a.getNetworkDNS),
		role(http.MethodPut, network+"/dns", store.PermNetworkUpdate, a.putNetworkDNS),
		role(http.MethodGet, "/dns/settings", store.PermSystemRead, a.getDNSSettings),
		role(http.MethodPut, "/dns/settings", store.PermNetworkUpdate, a.putDNSSettings),

		role(http.MethodGet, network+"/policy", store.PermPolicyRead, a.getPolicy),
		role(http.MethodPut, network+"/policy", store.PermPolicyWrite, a.replacePolicy),
		role(http.MethodPost, network+"/policy/validate", store.PermPolicyRead, a.validatePolicy),
		list(network+"/policy/revisions", store.PermPolicyRead, a.listPolicyVersions),

		list(network+"/routes", store.PermRouteRead, a.listSubnetRoutes),
		role(http.MethodGet, routePath, store.PermRouteRead, a.getSubnetRoute),
		retry(routePath+"/approve", store.PermRouteApprove, a.approveSubnetRoute),
		retry(routePath+"/revoke", store.PermRouteApprove, a.revokeSubnetRoute),

		list(network+"/exits", store.PermRouteRead, a.listExits),
		role(http.MethodGet, exitPath, store.PermRouteRead, a.getExit),
		retry(exitPath+"/approve", store.PermRouteApprove, a.approveExit),
		retry(exitPath+"/revoke", store.PermRouteApprove, a.revokeExit),

		list(network+"/nodes", store.PermNodeRead, a.listNodes),
		role(http.MethodGet, node, store.PermNodeRead, a.getNode),
		role(http.MethodPatch, node, store.PermNodeRename, a.updateNode),
		role(http.MethodDelete, node, store.PermNodeDelete, a.removeNode),
		retry(node+"/disable", store.PermNodeDisable, a.disableNode),
		retry(node+"/enable", store.PermNodeEnable, a.enableNode),
		retry(node+"/expire", store.PermNodeExpire, a.expireNode),
		retry(node+"/approve", store.PermNodeApprove, a.approveJoinRequest),
		retry(node+"/reject", store.PermNodeApprove, a.rejectJoinRequest),

		// Tags matter only to those who read the policy. A member's own nodes have none.
		role(http.MethodGet, network+"/tags", store.PermPolicyRead, a.listTags),
		retry(network+"/tags", store.PermNodeTag, a.createTag),
		role(http.MethodGet, network+"/tags/{tag}", store.PermPolicyRead, a.getTag),
		role(http.MethodPatch, network+"/tags/{tag}", store.PermNodeTag, a.renameTag),
		role(http.MethodDelete, network+"/tags/{tag}", store.PermNodeTag, a.deleteTag),

		list(network+"/preauth-keys", store.PermPreAuthRead, a.listPreAuthKeys),
		retry(network+"/preauth-keys", store.PermPreAuthCreate, a.createPreAuthKey),
		role(http.MethodDelete, network+"/preauth-keys/{key}", store.PermPreAuthRevoke, a.revokePreAuthKey),

		list("/users", store.PermUserRead, a.listUsers),
		// A stored digest of this body would be a cheap test for the password,
		// so this route takes no Idempotency-Key (ADR-199).
		role(http.MethodPost, "/users", store.PermUserManage, a.createUser),
		role(http.MethodGet, "/users/{user}", store.PermUserRead, a.getUser),
		role(http.MethodPatch, "/users/{user}", store.PermUserManage, a.updateUser),
		role(http.MethodDelete, "/users/{user}", store.PermUserManage, a.deleteUser),

		list("/role-bindings", store.PermRoleRead, a.listRoleBindings),
		retry("/role-bindings", store.PermRoleGrant, a.createRoleBinding),
		role(http.MethodDelete, "/role-bindings/{binding}", store.PermRoleGrant, a.deleteRoleBinding),

		list("/relays", store.PermRelayRead, a.listRelays),
		retry("/relays", store.PermRelayManage, a.createRelay),
		role(http.MethodPatch, "/relays/{relay}", store.PermRelayManage, a.updateRelay),
		role(http.MethodDelete, "/relays/{relay}", store.PermRelayManage, a.deleteRelay),

		list("/audit-events", store.PermAuditRead, a.listAuditEvents),

		// A token cannot manage tokens. The body of the POST holds a password, so
		// it takes no Idempotency-Key, like POST /users.
		listTokens,
		tokens(http.MethodPost, "/api-tokens", a.createToken),
		tokens(http.MethodGet, "/api-tokens/{token}", a.getToken),
		tokens(http.MethodDelete, "/api-tokens/{token}", a.revokeToken),

		role(http.MethodGet, "/health", store.PermSystemRead, a.health),
	}
}

// Login states in responses.
const (
	statusAuthenticated = "authenticated"
	statusTOTP          = "totp_required"
	statusEnroll        = "totp_enrollment_required"
)

type roleView struct {
	Role      string `json:"role"`
	NetworkID string `json:"networkId,omitempty"`
}

type meView struct {
	UserID                 string     `json:"userId"`
	Username               string     `json:"username"`
	DisplayName            string     `json:"displayName"`
	Roles                  []roleView `json:"roles"`
	TOTPRequired           bool       `json:"totpRequired"`
	TOTPEnabled            bool       `json:"totpEnabled"`
	RemainingRecoveryCodes int        `json:"remainingRecoveryCodes"`
}

func viewOf(p *store.Principal) *meView {
	v := &meView{
		UserID: p.User.UserID.String(), Username: p.User.Username, DisplayName: p.User.DisplayName, Roles: []roleView{},
		TOTPRequired: p.TOTPRequired(), TOTPEnabled: p.TOTPEnabled, RemainingRecoveryCodes: p.RemainingRecoveryCodes,
	}
	for _, b := range p.Roles {
		r := roleView{Role: string(b.Role)}
		if b.NetworkID != nil {
			r.NetworkID = b.NetworkID.String()
		}
		v.Roles = append(v.Roles, r)
	}
	return v
}

type loginView struct {
	Status        string   `json:"status"`
	CSRFToken     string   `json:"csrfToken,omitempty"`
	User          *meView  `json:"user,omitempty"`
	RecoveryCodes []string `json:"recoveryCodes,omitempty"`
}

// finish writes the result of a login step and its cookies.
func (a *API) finish(req *request, res auth.Result, recoveryCodes []string) error {
	switch res.Step {
	case auth.StepAuthenticated:
		clearCookie(req.w, loginName)
		setCookie(req.w, sessionName, res.Session, time.Duration(store.SessionMaxSeconds)*time.Second)
		a.events.emit("login", "authenticated", false)
		a.cfg.Meter.Login(true)
		writeJSON(req.w, http.StatusOK, loginView{Status: statusAuthenticated, CSRFToken: res.Session.CSRF(), User: viewOf(res.Principal), RecoveryCodes: recoveryCodes})
	case auth.StepTOTP, auth.StepEnroll:
		status := statusTOTP
		if res.Step == auth.StepEnroll {
			status = statusEnroll
		}
		setCookie(req.w, loginName, res.Challenge, loginStepMaxAge)
		writeJSON(req.w, http.StatusOK, loginView{Status: status})
	default:
		return errInternal
	}
	return nil
}

func (a *API) login(req *request) error {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	replace, _ := cookieToken(req.r, sessionName)
	pw := []byte(in.Password)
	defer clear(pw)
	res, err := a.cfg.Auth.Login(req.r.Context(), auth.LoginInput{Username: in.Username, Password: pw, Source: a.source(req.r), Replace: replace})
	if err != nil {
		return err
	}
	return a.finish(req, res, nil)
}

// loginStep reads the cookie of a login in progress.
func loginStep(req *request) (auth.Token, error) {
	t, ok := cookieToken(req.r, loginName)
	if !ok {
		return auth.Token{}, auth.ErrChallengeInvalid
	}
	return t, nil
}

type codeInput struct {
	Code         string `json:"code"`
	RecoveryCode string `json:"recoveryCode"`
}

func (a *API) loginCode(req *request) error {
	var in codeInput
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	t, err := loginStep(req)
	if err != nil {
		return err
	}
	replace, _ := cookieToken(req.r, sessionName)
	res, err := a.cfg.Auth.VerifyCode(req.r.Context(), t, auth.Code{TOTP: in.Code, Recovery: in.RecoveryCode}, a.source(req.r), replace)
	if err != nil {
		return err
	}
	return a.finish(req, res, nil)
}

type enrollmentView struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauthUri"`
}

func (a *API) loginEnroll(req *request) error {
	if err := decode(req, maxAuthBody, &struct{}{}); err != nil {
		return err
	}
	t, err := loginStep(req)
	if err != nil {
		return err
	}
	e, err := a.cfg.Auth.StartEnrollmentAtLogin(req.r.Context(), t)
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, enrollmentView{Secret: e.SecretBase32, OTPAuthURI: e.URI})
	return nil
}

func (a *API) loginEnrollConfirm(req *request) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	t, err := loginStep(req)
	if err != nil {
		return err
	}
	out, err := a.cfg.Auth.ConfirmEnrollmentAtLogin(req.r.Context(), t, in.Code, a.source(req.r))
	if err != nil {
		return err
	}
	return a.finish(req, out.Result, out.RecoveryCodes)
}

func (a *API) logout(req *request) error {
	if err := a.cfg.Auth.Logout(req.r.Context(), req.session); err != nil {
		return err
	}
	clearCookie(req.w, sessionName)
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) me(req *request) error {
	writeJSON(req.w, http.StatusOK, struct {
		*meView
		CSRFToken string `json:"csrfToken"`
	}{viewOf(req.principal), req.token.CSRF()})
	return nil
}

func (a *API) changePassword(req *request) error {
	var in struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
		codeInput
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	current, next := []byte(in.CurrentPassword), []byte(in.NewPassword)
	defer clear(current)
	defer clear(next)
	if err := a.cfg.Auth.ChangePassword(req.r.Context(), req.principal.User.UserID, current, next, auth.Code{TOTP: in.Code, Recovery: in.RecoveryCode}); err != nil {
		return err
	}
	// Every session of the user has ended, this one too.
	clearCookie(req.w, sessionName)
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) enroll(req *request) error {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	pw := []byte(in.Password)
	defer clear(pw)
	e, err := a.cfg.Auth.StartEnrollment(req.r.Context(), req.principal.User.UserID, pw)
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, enrollmentView{Secret: e.SecretBase32, OTPAuthURI: e.URI})
	return nil
}

func (a *API) enrollConfirm(req *request) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	out, err := a.cfg.Auth.ConfirmEnrollment(req.r.Context(), req.principal.User.UserID, in.Code)
	if err != nil {
		return err
	}
	return a.finish(req, out.Result, out.RecoveryCodes)
}

func (a *API) rotateRecoveryCodes(req *request) error {
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	pw := []byte(in.Password)
	defer clear(pw)
	codes, err := a.cfg.Auth.RotateRecoveryCodes(req.r.Context(), req.principal.User.UserID, pw, in.Code)
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}{codes})
	return nil
}
