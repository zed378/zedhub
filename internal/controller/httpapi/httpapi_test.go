package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler_HealthzAndAPIDenial(t *testing.T) {
	h := NewHandler()

	t.Run("HealthzLivenessOnly", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
		}
		if rec.Body.String() != "ok\n" {
			t.Fatalf("GET /healthz body = %q, want %q", rec.Body.String(), "ok\\n")
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
	})

	t.Run("HealthzRejectsPost", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/healthz", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST /healthz status = %d, want 405", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, problemContentType) {
			t.Fatalf("Content-Type = %q, want %s", ct, problemContentType)
		}
	})

	routes := []string{
		"/api/v1/networks",
		"/api/v1/networks/00000000-0000-4000-8000-000000000001",
		"/api/v1/networks/00000000-0000-4000-8000-000000000001/nodes",
		"/api/v1/networks/00000000-0000-4000-8000-000000000001/preauth-keys",
		"/api/v1/health",
	}
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete}
	for _, route := range routes {
		for _, method := range methods {
			req := httptest.NewRequest(method, route, strings.NewReader(`{"secret":"SYNTHETIC_SECRET_http"}`))
			req.Header.Set("Authorization", "Bearer "+"SYNTHETIC_SECRET_header")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want 403", method, route, rec.Code)
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("%s %s Cache-Control = %q, want no-store", method, route, cc)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, problemContentType) {
				t.Fatalf("%s %s Content-Type = %q, want %s", method, route, ct, problemContentType)
			}
			if strings.Contains(rec.Body.String(), "SYNTHETIC_SECRET") {
				t.Fatalf("%s %s leaked request secret", method, route)
			}
			var pd ProblemDetails
			if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
				t.Fatalf("%s %s invalid ProblemDetails JSON: %v", method, route, err)
			}
			if pd.Status != http.StatusForbidden || pd.Type == "" || pd.Title == "" {
				t.Fatalf("%s %s unexpected ProblemDetails: %+v", method, route, pd)
			}
		}
	}
}

func TestHandler_HTTPMethodsHeadersAndVersioning(t *testing.T) {
	h := NewHandler()

	t.Run("Healthz405IncludesAllowHeader", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/healthz", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST /healthz status = %d, want 405", rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
			t.Fatalf("Allow = %q, want %q", allow, "GET, HEAD")
		}
	})

	t.Run("HeadHealthzOmitsBody", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodHead, "/healthz", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("HEAD /healthz status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
			t.Fatalf("HEAD /healthz Content-Type = %q, want text/plain; charset=utf-8", ct)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("HEAD /healthz returned non-empty body: %q", rec.Body.String())
		}
	})

	t.Run("OtherAPIVersionsAndTraversalFailClosed", func(t *testing.T) {
		for _, tc := range []struct {
			path       string
			wantStatus int
			wantType   string
		}{
			{"/api/v2/networks", http.StatusNotFound, "urn:zedhub:problem:not-found"},
			{"/api/v1", http.StatusForbidden, "urn:zedhub:problem:remote-management-disabled"},
			{"/api/v1/../healthz", http.StatusForbidden, "urn:zedhub:problem:remote-management-disabled"},
		} {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("GET %s status = %d, want %d", tc.path, rec.Code, tc.wantStatus)
			}
			var pd ProblemDetails
			if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
				t.Fatalf("GET %s invalid JSON: %v", tc.path, err)
			}
			if pd.Type != tc.wantType {
				t.Fatalf("GET %s problem type = %q, want %q", tc.path, pd.Type, tc.wantType)
			}
		}
	})
}
