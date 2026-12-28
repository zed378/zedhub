package httpapi

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

const bearerScheme = "Bearer"

// usesToken reports whether a request wants to use an API token. The login
// routes ignore the header, so it cannot switch their origin check off.
func usesToken(rt route, r *http.Request) bool {
	return rt.access != AccessLogin && len(r.Header.Values("Authorization")) != 0
}

// authenticateToken needs no origin and no CSRF token: a browser never adds the
// Authorization header by itself.
func (a *API) authenticateToken(req *request) error {
	if len(req.r.CookiesNamed(sessionName)) != 0 {
		return errTwoCredentials
	}
	if req.route.access != AccessRole || req.route.sessionOnly {
		return errSession
	}
	values := req.r.Header.Values("Authorization")
	scheme, raw, _ := strings.Cut(values[0], " ")
	if len(values) != 1 || !strings.EqualFold(scheme, bearerScheme) {
		return auth.ErrAPIToken
	}
	t, err := auth.ParseAPIToken(raw)
	if err != nil {
		return auth.ErrAPIToken
	}
	p, err := a.cfg.Auth.AuthenticateAPIToken(req.r.Context(), t)
	if err != nil {
		return err
	}
	req.principal = p
	req.apiToken = &store.APITokenKey{Hash: t.APIHash(), ID: p.Token.TokenID}
	return nil
}

type tokenView struct {
	TokenID       string   `json:"tokenId"`
	UserID        string   `json:"userId"`
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	NetworkID     *string  `json:"networkId"`
	CreatedAt     string   `json:"createdAt"`
	ExpiresAt     string   `json:"expiresAt"`
	LastUsedAt    *string  `json:"lastUsedAt"`
	RevokedAt     *string  `json:"revokedAt"`
	RevokedReason string   `json:"revokedReason,omitempty"`
}

func viewToken(t *store.APIToken) tokenView {
	v := tokenView{
		TokenID: t.TokenID.String(), UserID: t.UserID.String(), Name: t.Name, Scopes: t.Scopes,
		CreatedAt: timestamp(t.CreatedAt), ExpiresAt: timestamp(t.ExpiresAt),
		LastUsedAt: optionalTimestamp(t.LastUsedAt), RevokedAt: optionalTimestamp(t.RevokedAt), RevokedReason: t.RevokedReason,
	}
	if t.NetworkID != nil {
		id := t.NetworkID.String()
		v.NetworkID = &id
	}
	return v
}

func (a *API) listTokens(req *request) error {
	q, err := a.query(req, false)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{}).ListAPITokens(req.r.Context(), q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, viewToken)
}

func (a *API) getToken(req *request) error {
	id, err := pathID(req, "token")
	if err != nil {
		return err
	}
	t, err := a.view(req, store.Access{}).GetAPIToken(req.r.Context(), id)
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, viewToken(t))
	return nil
}

func (a *API) createToken(req *request) error {
	var in struct {
		Name             string   `json:"name"`
		Scopes           []string `json:"scopes"`
		NetworkID        *string  `json:"networkId"`
		ExpiresInSeconds *int64   `json:"expiresInSeconds"`
		Password         string   `json:"password"`
		codeInput
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	pw := []byte(in.Password)
	defer clear(pw)
	life := store.DefaultAPITokenLifetime
	if in.ExpiresInSeconds != nil {
		life = *in.ExpiresInSeconds
	}
	// The form comes before the password, so that a typing error costs no code.
	if store.ValidateName(in.Name) != nil || store.ValidateScopes(in.Scopes, in.NetworkID != nil) != nil ||
		life < store.MinAPITokenLifetime || life > store.MaxAPITokenLifetime {
		return errBadRequest
	}
	slices.Sort(in.Scopes)
	var networkID *store.ID
	if in.NetworkID != nil {
		id, err := parseID(*in.NetworkID, errBadRequest)
		if err != nil {
			return err
		}
		networkID = &id
	}
	user := req.principal.User.UserID
	proof, err := a.cfg.Auth.Prove(req.r.Context(), user, pw, auth.Code{TOTP: in.Code, Recovery: in.RecoveryCode})
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	secret, err := auth.NewAPIToken()
	if err != nil {
		return err
	}
	now := a.now()
	meta := map[string]any{"name": in.Name, "scopes": in.Scopes, "expiresAt": now + life}
	if networkID != nil {
		meta["networkId"] = networkID.String()
	}
	t, err := a.view(req, store.Access{}).CreateAPIToken(req.r.Context(), store.CreateAPITokenParams{
		TokenID: id, UserID: user, TokenHash: secret.APIHash(), Name: in.Name, Scopes: in.Scopes, NetworkID: networkID,
		ExpiresAt: now + life, PasswordHash: proof.PasswordHash, Factor: proof.Factor, NowUnix: now,
		Audit: a.audit(req, store.AuditActionTokenCreate, "api_token", id, meta),
	})
	if errors.Is(err, store.ErrFactorRejected) {
		return auth.ErrInvalidCredentials
	}
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusCreated, struct {
		tokenView
		Secret string `json:"secret"`
	}{viewToken(t), secret.EncodeAPI()})
	return nil
}

func (a *API) revokeToken(req *request) error {
	id, err := pathID(req, "token")
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	if err := a.view(req, store.Access{}).RevokeAPIToken(req.r.Context(), store.RevokeAPITokenParams{
		TokenID: id, NowUnix: a.now(), Audit: a.audit(req, store.AuditActionTokenRevoke, "api_token", id, nil),
	}); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}
