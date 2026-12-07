package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type deniedBody struct{ reads int }

func (b *deniedBody) Read([]byte) (int, error) {
	b.reads++
	return 0, errors.New("synthetic-body-secret")
}

func (*deniedBody) Close() error { return nil }

// AB-04/AB-14/AB-15/AB-16/AB-21/AB-25: ADR-035 denies even apparently
// authenticated management requests before reading attacker-controlled bodies.
func TestAB15_AB21_AllManagementGroupsDeniedWithoutReadingBody(t *testing.T) {
	h := NewHandler()
	for _, path := range []string{
		"/api/v1", "/api/v1/", "/api/v1/auth/login", "/api/v1/auth/totp",
		"/api/v1/auth/logout", "/api/v1/auth/oidc/callback", "/api/v1/me",
		"/api/v1/networks/other/nodes/node/approve",
		"/api/v1/networks/other/preauth-keys/key",
		"/api/v1/networks/other/policy", "/api/v1/networks/other/routes/route/approve",
		"/api/v1/users/user", "/api/v1/role-bindings/binding",
		"/api/v1/api-tokens/token", "/api/v1/audit-events", "/api/v1/relays/relay",
		"/api/v1/health",
	} {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"} {
			t.Run(method+path, func(t *testing.T) {
				body := new(deniedBody)
				req := httptest.NewRequest(method, path+"?token=synthetic-query-secret", nil)
				req.Body = body
				req.ContentLength = 1 << 30
				req.Header.Set("Authorization", "Bearer synth-hdr")
				req.Header.Set("Cookie", "session=synthetic-cookie-secret")
				req.Header.Set("Origin", "https://synthetic-origin.invalid")
				req.Header.Set("X-CSRF-Token", "synthetic-csrf-secret")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden || body.reads != 0 {
					t.Fatalf("denial status=%d body reads=%d", rec.Code, body.reads)
				}
				var problem ProblemDetails
				if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
					t.Fatal("denial is not valid problem JSON")
				}
				if problem.Status != http.StatusForbidden || problem.Type != "urn:zedhub:problem:remote-management-disabled" {
					t.Fatal("request bypassed Phase 1 management denial")
				}
				if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != problemContentType {
					t.Fatal("denial missing non-cacheable problem headers")
				}
				if strings.Contains(rec.Body.String()+rec.Header().Get("Location"), "synthetic-") {
					t.Fatal("denial reflected credential or untrusted input")
				}
			})
		}
	}
	// The same handler must still expose its documented liveness control.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatal("liveness control failed")
	}
}

var _ io.ReadCloser = (*deniedBody)(nil)
