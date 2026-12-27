// Package httpapi serves the management API under /api/v1 (API). Without the
// account configuration, NewHandler refuses every management request (ADR-035).
package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
)

const problemContentType = "application/problem+json"

// ProblemDetails represents an RFC 9457 error payload (00-API-STANDARDS.md).
type ProblemDetails struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`

	// Only for a refused policy.
	CheckedRevision string            `json:"checkedRevision,omitempty"`
	Errors          []policyIssueView `json:"errors,omitempty"`
	Tests           []policyTestView  `json:"tests,omitempty"`
}

// NewHandler returns an http.Handler implementing P1-03's remote HTTP surface:
// GET /healthz returns 200 ok with no state disclosure; every /api/v1/* route
// (and any other unknown route) fails closed without reading or mutating controller state.
func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if r.URL.Path == "/healthz" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				writeProblem(w, ProblemDetails{
					Type:   "urn:zedhub:problem:method-not-allowed",
					Title:  "Method not allowed",
					Status: http.StatusMethodNotAllowed,
					Detail: "Only GET is supported on /healthz.",
				})
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("ok\n"))
			}
			return
		}

		if r.URL.Path == "/api/v1" || strings.HasPrefix(r.URL.Path, "/api/v1/") {
			writeProblem(w, ProblemDetails{
				Type:   "urn:zedhub:problem:remote-management-disabled",
				Title:  "Remote management is disabled",
				Status: http.StatusForbidden,
				Detail: "This controller has no configuration for remote management.",
			})
			return
		}

		writeProblem(w, ProblemDetails{
			Type:   "urn:zedhub:problem:not-found",
			Title:  "Not found",
			Status: http.StatusNotFound,
			Detail: "The requested resource was not found.",
		})
	})
}

func writeProblem(w http.ResponseWriter, p ProblemDetails) {
	body, err := json.Marshal(p)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", problemContentType)
	w.WriteHeader(p.Status)
	_, _ = w.Write(append(body, '\n'))
}
