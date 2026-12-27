package httpapi

import (
	"net/http"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

func (a *API) routes() []route {
	return []route{
		{http.MethodPost, "/auth/login", AccessLogin, a.login},
		{http.MethodPost, "/auth/totp", AccessLogin, a.loginCode},
		{http.MethodPost, "/auth/enroll", AccessLogin, a.loginEnroll},
		{http.MethodPost, "/auth/enroll/confirm", AccessLogin, a.loginEnrollConfirm},
		{http.MethodPost, "/auth/logout", AccessSession, a.logout},
		{http.MethodGet, "/me", AccessSession, a.me},
		{http.MethodPost, "/me/password", AccessSession, a.changePassword},
		{http.MethodPost, "/me/totp", AccessSession, a.enroll},
		{http.MethodPost, "/me/totp/confirm", AccessSession, a.enrollConfirm},
		{http.MethodPost, "/me/recovery-codes", AccessSession, a.rotateRecoveryCodes},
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
