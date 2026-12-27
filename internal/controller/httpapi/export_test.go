package httpapi

import (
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
