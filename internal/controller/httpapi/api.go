package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	basePath = "/api/v1"

	// The __Host- prefix makes the browser refuse a cookie that another host or
	// a plain HTTP page tries to set (ADR-196).
	sessionName = "__Host-zedhub_session"
	loginName   = "__Host-zedhub_login"
	csrfHeader  = "X-CSRF-Token"

	// Initial values.
	maxAuthBody     = 4 << 10
	readTimeout     = 10 * time.Second
	writeTimeout    = 20 * time.Second
	loginStepMaxAge = 5 * time.Minute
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
)

// Observer receives fixed event and outcome names, never request data (AB-21).
type Observer interface {
	Auth(event, outcome string, failed bool)
}

// Config holds the parts of the management API.
type Config struct {
	Auth *auth.Service
	// PublicOrigin is the exact origin of the console, https://host[:port].
	PublicOrigin string
	// SourceIP returns the client address only when the transport trusts it (ADR-084).
	SourceIP func(ctx context.Context) (netip.Addr, bool)
	Observer Observer
	Now      func() time.Time
}

// API serves /api/v1.
type API struct {
	cfg    Config
	origin string
	mux    *http.ServeMux
	events *eventBudget
}

type route struct {
	method  string
	path    string
	access  Access
	handler func(*request) error
}

// request carries one call. Session and principal are set for AccessSession.
type request struct {
	w         http.ResponseWriter
	r         *http.Request
	token     auth.Token
	session   *store.Session
	principal *store.Principal
}

// New builds the API and refuses an incomplete configuration.
func New(cfg Config) (*API, error) {
	if cfg.Auth == nil || cfg.SourceIP == nil {
		return nil, errors.New("management API configuration is incomplete")
	}
	origin, err := ParseOrigin(cfg.PublicOrigin)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	a := &API{cfg: cfg, origin: origin, mux: http.NewServeMux(), events: newEventBudget(cfg.Observer, cfg.Now)}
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
	if (rt.access != AccessLogin && rt.access != AccessSession) || rt.handler == nil {
		return fmt.Errorf("route %s %s has no access rule", rt.method, rt.path)
	}
	a.mux.HandleFunc(rt.method+" "+basePath+rt.path, func(w http.ResponseWriter, r *http.Request) {
		if err := a.serve(rt, w, r); err != nil {
			a.events.record(rt.path, writeError(w, err))
		}
	})
	return nil
}

func (a *API) serve(rt route, w http.ResponseWriter, r *http.Request) error {
	req := &request{w: w, r: r}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if err := a.checkOrigin(r); err != nil {
			return err
		}
	}
	if rt.access == AccessSession {
		if err := a.authenticate(req); err != nil {
			return err
		}
	}
	return rt.handler(req)
}

// ServeHTTP answers every request itself, also unknown paths and methods, so
// that all errors have the same form.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

	// ServeMux redirects an unclean path. An API must not.
	if path.Clean(r.URL.Path) != r.URL.Path {
		writeProblem(w, *errNotFound)
		return
	}
	if handler, pattern := a.mux.Handler(r); pattern != "" {
		handler.ServeHTTP(w, r)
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

// decode reads one JSON object with known fields only.
func decode(req *request, limit int64, into any) error {
	mt, params, err := mime.ParseMediaType(req.r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return errMediaType
	}
	d := json.NewDecoder(http.MaxBytesReader(req.w, req.r.Body, limit))
	d.DisallowUnknownFields()
	err = d.Decode(into)
	if err == nil {
		_, err = d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return errTooLarge
	}
	return errBadRequest
}

func (a *API) source(r *http.Request) netip.Addr {
	if addr, ok := a.cfg.SourceIP(r.Context()); ok {
		return addr
	}
	return netip.Addr{}
}
