package httpapi

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// Routes lists every registered route, for tests that must cover all of them.
func (a *API) Routes() []string {
	var out []string
	for _, r := range a.routes() {
		out = append(out, r.method+" "+r.path)
	}
	return out
}

// NoLoadLimit lets a test with a fixed clock send any number of requests.
func (a *API) NoLoadLimit() {
	a.load.now = func() time.Time { a.load.users = map[store.ID]*allowance{}; return time.Time{} }
}

// HoldPolicyChecks takes all places for policy checks until the returned call.
func (a *API) HoldPolicyChecks() (release func()) {
	for range cap(a.policyChecks) {
		a.policyChecks <- struct{}{}
	}
	return func() {
		for range cap(a.policyChecks) {
			<-a.policyChecks
		}
	}
}

// StatusOf returns the status that an error of the store leads to.
func StatusOf(err error) int {
	p, _ := classify(err)
	return p.Status
}

// SetMaxExportRows lowers the row limit of an export for one test.
func SetMaxExportRows(t *testing.T, n int) {
	old := maxExportRows
	maxExportRows = n
	t.Cleanup(func() { maxExportRows = old })
}

// ParseAuditQuery reads a query as the audit route does.
func ParseAuditQuery(raw string) (store.AuditQuery, error) {
	a := &API{cursorKey: [32]byte{1}}
	r := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: basePath + "/audit-events", RawQuery: raw}}
	_, q, _, err := a.auditQuery(&request{r: r, principal: &store.Principal{}})
	return q, err
}
