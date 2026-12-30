package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/loginlimit"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	basePath = "/api/v1"

	// The __Host- prefix makes the browser refuse a cookie that another host or
	// a plain HTTP page tries to set (ADR-196).
	sessionName = "__Host-zedhub_session"
	loginName   = "__Host-zedhub_login"
	csrfHeader  = "X-CSRF-Token"

	replayHeader = "Idempotency-Key"

	// Initial values.
	maxAuthBody     = 4 << 10
	readTimeout     = 10 * time.Second
	writeTimeout    = 20 * time.Second
	loginStepMaxAge = 5 * time.Minute

	logoutPath = "/auth/logout"
)

// Access says who may call a route. The zero value is not usable, so a route
// without an explicit choice cannot be registered.
type Access int

const (
	// AccessLogin is open to callers without a session. The handler must rely
	// only on credentials or on the login step.
	AccessLogin Access = iota + 1
	// AccessSession needs a live session, and a CSRF token for a change. It
	// gives access only to the own account of the caller.
	AccessSession
	// AccessRole also needs the permission of the route. The store checks it in
	// the transaction of the request (ADR-198).
	AccessRole
)

// Observer receives fixed event and outcome names, never request data (AB-21).
type Observer interface {
	Auth(event, outcome string, failed bool)
}

// Config holds the parts of the management API.
type Config struct {
	Auth *auth.Service
	Repo store.Repository
	// Pepper makes the verifiers of new pre-auth keys (ADR-061).
	Pepper pepper.Secret
	// PublicOrigin is the exact origin of the console, https://host[:port].
	PublicOrigin string
	// SourceIP returns the client address only when the transport trusts it (ADR-084).
	SourceIP func(ctx context.Context) (netip.Addr, bool)
	Observer Observer
	// Meter is optional.
	Meter Meter
	// Presence is optional. Without it the state of every connection is unknown.
	Presence Presence
	Now      func() time.Time
}

// API serves /api/v1.
type API struct {
	cfg       Config
	origin    string
	mux       *http.ServeMux
	events    *eventBudget
	load      *loadLimit
	joinLimit *loginlimit.Limiter
	// policyChecks holds one place for each policy that is being checked.
	policyChecks chan struct{}
	exports      exportSlots
	// cursorKey signs list cursors. It is new in every process.
	cursorKey [32]byte
}

type route struct {
	method  string
	path    string
	access  Access
	handler func(*request) error
	perm    store.Permission
	// list routes take query parameters, retry routes an Idempotency-Key.
	list, retry bool
	// sessionOnly routes refuse an API token before it is looked up.
	sessionOnly bool
}

// request carries one call. Session and principal are not set for AccessLogin.
// A request with an API token has apiToken instead of token and session.
type request struct {
	route     route
	w         http.ResponseWriter
	r         *http.Request
	token     auth.Token
	session   *store.Session
	principal *store.Principal
	apiToken  *store.APITokenKey
	bodySum   [sha256.Size]byte
}

// New builds the API and refuses an incomplete configuration.
func New(cfg Config) (*API, error) {
	pep, ok := cfg.Pepper.Bytes()
	clear(pep[:])
	if cfg.Auth == nil || cfg.Repo == nil || !ok || cfg.SourceIP == nil {
		return nil, errors.New("management API configuration is incomplete")
	}
	origin, err := ParseOrigin(cfg.PublicOrigin)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Meter == nil {
		cfg.Meter = noMeter{}
	}
	if cfg.Presence == nil {
		cfg.Presence = noPresence{}
	}
	joinLimit, err := loginlimit.New(cfg.Now)
	if err != nil {
		return nil, fmt.Errorf("create the join code limiter: %w", err)
	}
	a := &API{cfg: cfg, origin: origin, mux: http.NewServeMux(), events: newEventBudget(cfg.Observer, cfg.Now), load: newLoadLimit(cfg.Now),
		joinLimit: joinLimit, policyChecks: make(chan struct{}, maxPolicyChecks)}
	if _, err := rand.Read(a.cursorKey[:]); err != nil {
		return nil, fmt.Errorf("create the cursor key: %w", err)
	}
	for _, rt := range a.routes() {
		if err := a.register(rt); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// ParseOrigin returns the form that browsers send in the Origin header.
func ParseOrigin(raw string) (string, error) {
	invalid := errors.New("public origin must look like https://host[:port]")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") || strings.ContainsAny(raw, "#*") {
		return "", invalid
	}
	host := strings.ToLower(u.Host)
	return "https://" + strings.TrimSuffix(host, ":443"), nil
}

func (a *API) register(rt route) error {
	known := rt.access == AccessLogin || rt.access == AccessSession || rt.access == AccessRole
	if !known || rt.handler == nil || (rt.access == AccessRole) != rt.perm.IsValid() {
		return fmt.Errorf("route %s %s has no access rule", rt.method, rt.path)
	}
	a.mux.HandleFunc(rt.method+" "+basePath+rt.path, func(w http.ResponseWriter, r *http.Request) {
		if err := a.serve(rt, w, r); err != nil {
			p := writeError(w, err)
			a.events.record(rt.path, p)
			if rt.access == AccessLogin && p.Status == http.StatusUnauthorized {
				a.cfg.Meter.Login(false)
			}
		}
	})
	return nil
}

func (a *API) serve(rt route, w http.ResponseWriter, r *http.Request) error {
	req := &request{route: rt, w: w, r: r}
	byToken := usesToken(rt, r)
	if !byToken && r.Method != http.MethodGet && r.Method != http.MethodHead {
		if err := a.checkOrigin(r); err != nil {
			return err
		}
	}
	if rt.access != AccessLogin {
		authenticate := a.authenticate
		if byToken {
			authenticate = a.authenticateToken
		}
		if err := authenticate(req); err != nil {
			return err
		}
		// A user who spent the allowance must still be able to end the session.
		if rt.path != logoutPath {
			leave, err := a.load.enter(req.caller(), r.Method)
			if err != nil {
				return err
			}
			defer leave()
		}
	}
	if len(r.Header.Values(replayHeader)) != 0 && !rt.retry {
		return errNoReplay
	}
	if r.URL.RawQuery != "" && !rt.list {
		return errBadQuery
	}
	return rt.handler(req)
}

// ServeHTTP answers every request itself, also unknown paths and methods, so
// that all errors have the same form.
func (a *API) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	w := &statusWriter{ResponseWriter: out}
	started := time.Now()
	export := r.URL.Path == basePath+"/audit-events" && strings.Contains(r.URL.RawQuery, "format=")
	defer func() { a.cfg.Meter.Request(w.status, time.Since(started), export) }()
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	// A client that sends its body slowly must not hold the stream (AB-04).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(readTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))

	ctx, cancel := context.WithTimeout(r.Context(), readTimeout)
	defer cancel()
	r = r.WithContext(ctx)

	// ServeMux redirects an unclean path. An API must not.
	if path.Clean(r.URL.Path) != r.URL.Path {
		writeProblem(w, *errNotFound)
		return
	}
	if _, pattern := a.mux.Handler(r); pattern != "" {
		// Only the mux itself fills in the path values.
		a.mux.ServeHTTP(w, r)
		return
	}
	if allowed := a.allowedMethods(r); allowed != "" {
		h.Set("Allow", allowed)
		writeProblem(w, *problem(http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", "The resource does not support this method."))
		return
	}
	writeProblem(w, *errNotFound)
}

func (a *API) allowedMethods(r *http.Request) string {
	var allowed []string
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		probe := &http.Request{Method: m, URL: r.URL, Host: r.Host}
		if _, pattern := a.mux.Handler(probe); pattern != "" {
			allowed = append(allowed, m)
		}
	}
	return strings.Join(allowed, ", ")
}

// checkOrigin refuses a change that did not come from the console itself. A
// missing header is refused too, because every browser sends it with a change.
func (a *API) checkOrigin(r *http.Request) error {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != a.origin {
		return errOrigin
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || (len(site) == 1 && site[0] != "same-origin") {
		return errOrigin
	}
	return nil
}

// cookieToken reads a token. Two cookies with one name are refused, because
// nobody can tell which one the browser meant.
func cookieToken(r *http.Request, name string) (auth.Token, bool) {
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 {
		return auth.Token{}, false
	}
	t, err := auth.ParseToken(cookies[0].Value)
	return t, err == nil
}

func (a *API) authenticate(req *request) error {
	t, ok := cookieToken(req.r, sessionName)
	if !ok {
		return auth.ErrNoSession
	}
	sess, p, err := a.cfg.Auth.Authenticate(req.r.Context(), t)
	if err != nil {
		if errors.Is(err, auth.ErrNoSession) {
			clearCookie(req.w, sessionName)
		}
		return err
	}
	if req.r.Method != http.MethodGet && req.r.Method != http.MethodHead {
		if got := req.r.Header.Values(csrfHeader); len(got) != 1 || !t.CheckCSRF(got[0]) {
			return errCSRF
		}
	}
	req.token, req.session, req.principal = t, sess, p
	return nil
}

func setCookie(w http.ResponseWriter, name string, t auth.Token, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: t.Encode(), Path: "/", MaxAge: int(maxAge.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func checkMediaType(req *request) error {
	mt, params, err := mime.ParseMediaType(req.r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return errMediaType
	}
	return nil
}

// decode reads one JSON object with known fields only.
func decode(req *request, limit int64, into any) error {
	if err := checkMediaType(req); err != nil {
		return err
	}
	raw, err := readBody(req, limit)
	if err != nil {
		return err
	}
	// The body can hold a password.
	defer clear(raw)
	if strictjson.Check(raw) != nil {
		return errBadRequest
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(into) != nil {
		return errBadRequest
	}
	return nil
}

func (a *API) source(r *http.Request) netip.Addr {
	if addr, ok := a.cfg.SourceIP(r.Context()); ok {
		return addr
	}
	return netip.Addr{}
}
