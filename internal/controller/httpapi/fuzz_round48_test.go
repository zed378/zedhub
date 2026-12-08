package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type unreadBodyR48 struct{ t *testing.T }

func (b unreadBodyR48) Read([]byte) (int, error) {
	b.t.Fatal("Phase 1 HTTP boundary read an untrusted body (ADR-035)")
	return 0, io.EOF
}

func (unreadBodyR48) Close() error { return nil }

// ADR-035/AB-15/AB-21: arbitrary paths must never enable remote management,
// consume a body, or change their response when request secrets change.
func FuzzHTTPBoundary(f *testing.F) {
	for _, path := range []string{"/healthz", "/healthz/", "/api/v1", "/api/v1/networks", "/api/v1/../healthz", "/api/v1%2fnetworks", "", "/\x00"} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			f.Add(path, method)
		}
	}
	h := NewHandler()
	f.Fuzz(func(t *testing.T, path, method string) {
		if len(path) > 4096 || len(method) > 32 {
			return
		}
		want := http.StatusNotFound
		switch {
		case path == "/healthz":
			want = http.StatusMethodNotAllowed
			if method == http.MethodGet || method == http.MethodHead {
				want = http.StatusOK
			}
		case path == "/api/v1" || strings.HasPrefix(path, "/api/v1/"):
			want = http.StatusForbidden
		}
		var previous *httptest.ResponseRecorder
		for _, secret := range []string{"SYNTHETIC_R48_FIRST", "SYNTHETIC_R48_SECOND"} {
			r := &http.Request{Method: method, URL: &url.URL{Path: path, RawQuery: secret}, Header: make(http.Header), Body: unreadBodyR48{t}, ContentLength: 1 << 30}
			r.Header.Set("Authorization", "Bearer "+secret)
			r.Header.Set("Cookie", secret)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != want || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("unexpected HTTP status or security headers")
			}
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatal("response disclosed request secret")
			}
			if want != http.StatusOK {
				var problem ProblemDetails
				if json.Unmarshal(rec.Body.Bytes(), &problem) != nil || problem.Status != want || problem.Type == "" || problem.Title == "" || rec.Header().Get("Content-Type") != problemContentType {
					t.Fatal("invalid Problem Details response")
				}
			} else if method == http.MethodHead && rec.Body.Len() != 0 || method == http.MethodGet && rec.Body.String() != "ok\n" {
				t.Fatal("health response disclosed extra state")
			}
			if previous != nil && (previous.Body.String() != rec.Body.String() || previous.Code != rec.Code) {
				t.Fatal("response depends on request secrets")
			}
			previous = rec
		}
	})
}
