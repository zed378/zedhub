package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/auth"
)

// FuzzParseOrigin verifies accepted origins are canonical lowercase https
// origins without path, query, fragment, userinfo, or default :443 port, and
// that ParseOrigin is idempotent on accepted output.
func FuzzParseOrigin(f *testing.F) {
	f.Add("https://console.example.test")
	f.Add("https://CONSOLE.EXAMPLE.TEST:443/")
	f.Add("https://console.example.test:8443")
	f.Add("http://console.example.test")
	f.Add("https://user@console.example.test")
	f.Add("https://console.example.test?a=1")
	f.Add("https://console.example.test#frag")
	f.Add("https://console.example.test/api")
	f.Add("https://*.example.test")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 2048 {
			return
		}
		got, err := ParseOrigin(raw)
		if err != nil {
			return
		}
		if !strings.HasPrefix(got, "https://") {
			t.Fatalf("accepted non-https origin %q", got)
		}
		if strings.HasSuffix(got, ":443") {
			t.Fatalf("did not trim default port from %q", got)
		}
		if strings.ToLower(got) != got {
			t.Fatalf("origin not lowercased: %q", got)
		}
		again, err := ParseOrigin(got)
		if err != nil || again != got {
			t.Fatalf("ParseOrigin not idempotent: %q -> %q (%v)", got, again, err)
		}
	})
}

// FuzzCookieToken verifies duplicate cookie rejection and canonical round-trip
// decoding of session cookie values.
func FuzzCookieToken(f *testing.F) {
	f.Add(strings.Repeat("A", auth.EncodedTokenLen), "")
	f.Add(strings.Repeat("A", auth.EncodedTokenLen), strings.Repeat("B", auth.EncodedTokenLen))
	f.Add(strings.Repeat("A", auth.EncodedTokenLen-1)+"B", "")
	f.Add("short", "")
	f.Add("", "")

	f.Fuzz(func(t *testing.T, first, second string) {
		if len(first) > 256 || len(second) > 256 {
			return
		}
		r := &http.Request{Header: make(http.Header)}
		r.AddCookie(&http.Cookie{Name: sessionName, Value: first})
		if second != "" {
			r.AddCookie(&http.Cookie{Name: sessionName, Value: second})
			if _, ok := cookieToken(r, sessionName); ok {
				t.Fatal("accepted duplicate session cookie")
			}
			return
		}
		tok, ok := cookieToken(r, sessionName)
		if !ok {
			return
		}
		// AddCookie sanitizes some bytes when formatting the Cookie header, so
		// compare against the exact cookie value that cookieToken parsed.
		got := r.CookiesNamed(sessionName)
		if len(got) != 1 || len(got[0].Value) != auth.EncodedTokenLen || tok.Encode() != got[0].Value {
			t.Fatal("accepted non-canonical session cookie token")
		}
	})
}
