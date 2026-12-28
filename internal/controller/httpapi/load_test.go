package httpapi

import (
	"encoding/binary"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

func loadUser(n uint32) (c caller) {
	binary.BigEndian.PutUint32(c.id[:], n+1)
	return c
}

func fuzzRequest(match, query string) *http.Request {
	return &http.Request{Method: http.MethodGet, URL: &url.URL{Path: basePath, RawQuery: query}, Header: http.Header{"If-Match": {match}}}
}

func TestAB04_RBACLoadAllowance(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newLoadLimit(func() time.Time { return now })
	spend := func(user caller, method string, want int) {
		t.Helper()
		for i := range want {
			leave, err := l.enter(user, method)
			if err != nil {
				t.Fatalf("%s %d of %d refused: %v", method, i+1, want, err)
			}
			leave()
		}
		var limited *auth.LimitedError
		if _, err := l.enter(user, method); !errors.As(err, &limited) || limited.RetryAfter <= 0 || limited.RetryAfter > 2*time.Second {
			t.Fatalf("%s over the allowance: %v", method, err)
		}
	}
	spend(loadUser(1), "DELETE", writesPerMinute)
	spend(loadUser(1), "GET", readsPerMinute)
	spend(loadUser(2), "POST", writesPerMinute) // Another user is not affected.
	now = now.Add(-time.Hour)
	spend(loadUser(1), "POST", 0)
	now = now.Add(30 * time.Second)
	spend(loadUser(1), "POST", writesPerMinute/2)
	now = now.Add(time.Hour)
	spend(loadUser(1), "POST", writesPerMinute)
}

func TestAB04_RBACLoadCapacity(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newLoadLimit(func() time.Time { return now })
	for i := range uint32(maxLoadUsers) {
		if err := l.charge(loadUser(i), "GET", 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.charge(loadUser(maxLoadUsers), "GET", 1); !errors.Is(err, errOverloaded) {
		t.Fatalf("one user too many: %v", err)
	}
	if err := l.charge(loadUser(0), "GET", 1); err != nil {
		t.Fatalf("a known user: %v", err)
	}
	now = now.Add(time.Minute)
	if err := l.charge(loadUser(maxLoadUsers), "GET", 1); err != nil || len(l.users) != 1 {
		t.Fatalf("after a minute: %v, %d users", err, len(l.users))
	}

	var leave func()
	for i := range maxParallel {
		var err error
		if leave, err = l.enter(loadUser(uint32(i)), "GET"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.enter(loadUser(0), "GET"); !errors.Is(err, errOverloaded) {
		t.Fatalf("one request too many: %v", err)
	}
	leave()
	if _, err := l.enter(loadUser(0), "GET"); err != nil {
		t.Fatalf("a free slot: %v", err)
	}
}

// FuzzRBACHeadersAndQuery checks that no If-Match value or query is accepted in
// two spellings and that a cursor is only accepted with its own signature.
func FuzzRBACHeadersAndQuery(f *testing.F) {
	a := &API{cursorKey: [32]byte{1}}
	user := &store.Principal{User: store.User{UserID: loadUser(1).id}}
	f.Add(etag(store.Tag{1}), "limit=5&cursor=abc.def")
	f.Add(`W/"x"`, "networkId=00000001-0000-0000-0000-000000000000&limit=0")
	f.Add("*", "cursor=a&cursor=b;c")
	f.Add("", "%zz")
	f.Fuzz(func(t *testing.T, match, query string) {
		if len(match)+len(query) > 4096 {
			return
		}
		r := fuzzRequest(match, query)
		req := &request{r: r, principal: user}
		if tag, err := ifMatch(req); err == nil && etag(*tag) != match {
			t.Fatal("a second spelling of a tag was accepted")
		}
		q, err := a.query(req, true)
		if err != nil {
			return
		}
		if q.page.Cursor != "" && r.URL.Query().Get("cursor") != q.page.Cursor+"."+a.cursorMAC(q.scope, q.page.Cursor) {
			t.Fatal("a cursor without its signature was accepted")
		}
		if q.page.Limit < 0 || (q.networkID != nil && r.URL.Query().Get("networkId") != q.networkID.String()) {
			t.Fatal("a value changed while it was read")
		}
	})
}

// Scripts can take most places, but some stay for browsers.
func TestAB04_TokensLeavePlaces(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newLoadLimit(func() time.Time { return now })
	script := func(n uint32) caller { c := loadUser(n); c.token = true; return c }
	var leave func()
	for i := range uint32(maxTokenParallel) {
		var err error
		if leave, err = l.enter(script(i), "GET"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.enter(script(1), "GET"); !errors.Is(err, errOverloaded) {
		t.Fatalf("one script too many: %v", err)
	}
	for i := range uint32(maxParallel - maxTokenParallel) {
		if _, err := l.enter(loadUser(1000+i), "GET"); err != nil {
			t.Fatalf("browser %d: %v", i, err)
		}
	}
	leave()
	if _, err := l.enter(loadUser(2000), "GET"); err != nil {
		t.Fatalf("a free place: %v", err)
	}
	// A script that finds no general place gives its own one back.
	if _, err := l.enter(script(1), "GET"); !errors.Is(err, errOverloaded) || len(l.tokenSlots) != maxTokenParallel-1 {
		t.Fatalf("a full controller: %v, %d token places taken", err, len(l.tokenSlots))
	}
}
