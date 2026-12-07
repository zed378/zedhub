package httpapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// AB-21: reflecting a request URL, method, header or body in any response
// branch would expose credentials or the operator's private tunnel hostname.
func TestAB21_R46AllResponseBranchesExcludeRequestCanaries(t *testing.T) {
	const canary = "R46_SYNTHETIC_REQUEST_CANARY"
	h := NewHandler()
	for _, tc := range []struct {
		name, method, path string
		status             int
	}{
		{"health get", "GET", "/healthz", http.StatusOK},
		{"health head", "HEAD", "/healthz", http.StatusOK},
		{"health method", canary, "/healthz", http.StatusMethodNotAllowed},
		{"management root", "GET", "/api/v1", http.StatusForbidden},
		{"management path", "POST", "/api/v1/" + canary, http.StatusForbidden},
		{"unknown path", "GET", "/" + canary, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://"+canary+".invalid"+tc.path+"?token="+canary, strings.NewReader(canary))
			req.Header.Set("Authorization", "Bearer "+canary)
			req.Header.Set("Cookie", "session="+canary)
			req.Header.Set("X-Forwarded-Host", canary+".invalid")
			req.Header.Set("X-Request-ID", canary)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("response status=%d, want %d", rec.Code, tc.status)
			}
			if strings.Contains(rec.Body.String()+fmt.Sprint(rec.Header()), canary) {
				t.Fatal("request canary reached response body or headers")
			}
		})
	}
}
