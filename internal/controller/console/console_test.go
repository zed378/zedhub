package console

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	testScript = "\n\t{ import(\"/_app/immutable/entry/start.abc.js\"); }\n"
	testIndex  = "<!doctype html><html><head><title>Zedhub</title></head><body><div><script>" + testScript + "</script></div></body></html>"
	testChunk  = "/_app/immutable/entry/start.abc.js"
)

// testBuild makes a build with a correct manifest.
func testBuild(t *testing.T, index string) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{
		indexFile:              {Data: []byte(index)},
		testChunk[1:]:          {Data: []byte("export {};")},
		"_app/version.json":    {Data: []byte(`{"version":"dev"}`)},
		"_app/immutable/a.css": {Data: []byte("body{}")},
	}
	sums := map[string]string{}
	for name, f := range files {
		sum := sha256.Sum256(f.Data)
		sums[name] = hex.EncodeToString(sum[:])
	}
	raw, err := json.Marshal(sums)
	if err != nil {
		t.Fatal(err)
	}
	files[manifestFile] = &fstest.MapFile{Data: raw}
	files[placeholderFile] = &fstest.MapFile{Data: []byte("<!doctype html><h1>This build has no web console</h1>")}
	return files
}

func ask(h http.Handler, method, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, target, nil))
	return w
}

func TestHandler_ServesPagesAndFiles(t *testing.T) {
	h, err := New(testBuild(t, testIndex))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(testScript))
	hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	for target, want := range map[string]struct {
		status             int
		contentType, cache string
	}{
		"/":                       {200, "text/html; charset=utf-8", "no-store"},
		"/index.html":             {200, "text/html; charset=utf-8", "no-store"},
		"/login":                  {200, "text/html; charset=utf-8", "no-store"},
		"/device?x=1":             {200, "text/html; charset=utf-8", "no-store"},
		"/networks/a/nodes/b":     {200, "text/html; charset=utf-8", "no-store"},
		testChunk:                 {200, "text/javascript; charset=utf-8", "public, max-age=31536000, immutable"},
		"/_app/immutable/a.css":   {200, "text/css; charset=utf-8", "public, max-age=31536000, immutable"},
		"/_app/version.json":      {200, "application/json", "no-store"},
		"/_app/immutable/gone.js": {404, "text/plain; charset=utf-8", "no-store"},
		"/_app/immutable":         {404, "text/plain; charset=utf-8", "no-store"},
		"/_app":                   {404, "text/plain; charset=utf-8", "no-store"},
		"/api":                    {404, "text/plain; charset=utf-8", "no-store"},
		"/api/v2/networks":        {404, "text/plain; charset=utf-8", "no-store"},
		"/healthz/x":              {404, "text/plain; charset=utf-8", "no-store"},
		"/zedhub.relay.v1.X/Y":    {404, "text/plain; charset=utf-8", "no-store"},
		"/favicon.ico":            {404, "text/plain; charset=utf-8", "no-store"},
		"/manifest.json":          {404, "text/plain; charset=utf-8", "no-store"},
		"/placeholder.html":       {404, "text/plain; charset=utf-8", "no-store"},
		"/login/":                 {404, "text/plain; charset=utf-8", "no-store"},
		"//login":                 {404, "text/plain; charset=utf-8", "no-store"},
		"/a/../login":             {404, "text/plain; charset=utf-8", "no-store"},
		"/%2e%2e/%2e%2e/etc":      {404, "text/plain; charset=utf-8", "no-store"},
		"/login%2Fx":              {404, "text/plain; charset=utf-8", "no-store"},
		`/a%5Cb`:                  {404, "text/plain; charset=utf-8", "no-store"},
		"/a%00b":                  {404, "text/plain; charset=utf-8", "no-store"},
	} {
		get, head := ask(h, "GET", target), ask(h, "HEAD", target)
		if get.Code != want.status || get.Header().Get("Content-Type") != want.contentType || get.Header().Get("Cache-Control") != want.cache {
			t.Errorf("GET %s = %d %q %q, want %+v", target, get.Code, get.Header().Get("Content-Type"), get.Header().Get("Cache-Control"), want)
		}
		if want.status == 200 && (head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != get.Header().Get("Content-Length")) {
			t.Errorf("HEAD %s = %d with %d bytes", target, head.Code, head.Body.Len())
		}
		policy := get.Header().Get("Content-Security-Policy")
		for _, part := range []string{"default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'"} {
			if !strings.Contains(policy, part) {
				t.Errorf("GET %s has the policy %q", target, policy)
			}
		}
		if strings.Contains(policy, "unsafe") || (want.status == 200) != strings.Contains(policy, "script-src 'self' "+hash+";") {
			t.Errorf("GET %s has the policy %q", target, policy)
		}
		if get.Header().Get("X-Content-Type-Options") != "nosniff" || get.Header().Get("X-Frame-Options") != "DENY" ||
			get.Header().Get("Referrer-Policy") != "no-referrer" || get.Header().Get("Set-Cookie") != "" {
			t.Errorf("GET %s has the headers %v", target, get.Header())
		}
		if want.status == 404 && strings.TrimSpace(get.Body.String()) != "not found" {
			t.Errorf("GET %s repeats something: %q", target, get.Body.String())
		}
	}
}

func TestHandler_RefusesOtherMethods(t *testing.T) {
	h, err := New(testBuild(t, testIndex))
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "OPTIONS", "PATCH"} {
		for _, target := range []string{"/", "/login", testChunk} {
			w := ask(h, method, target)
			if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s %s = %d, %v", method, target, w.Code, w.Header())
			}
		}
	}
}

func TestNew_RefusesBuildsThatDoNotBelongTogether(t *testing.T) {
	alter := func(change func(fstest.MapFS)) fstest.MapFS {
		files := testBuild(t, testIndex)
		change(files)
		return files
	}
	cases := map[string]struct {
		files fstest.MapFS
		want  error
	}{
		"placeholder only": {fstest.MapFS{placeholderFile: {Data: []byte("This build has no web console")}}, ErrNotBuilt},
		"empty":            {fstest.MapFS{}, ErrNotBuilt},
		"no manifest":      {alter(func(f fstest.MapFS) { delete(f, manifestFile) }), ErrInvalidBuild},
		"bad manifest":     {alter(func(f fstest.MapFS) { f[manifestFile] = &fstest.MapFile{Data: []byte("[]")} }), ErrInvalidBuild},
		"missing chunk":    {alter(func(f fstest.MapFS) { delete(f, testChunk[1:]) }), ErrInvalidBuild},
		"changed chunk":    {alter(func(f fstest.MapFS) { f[testChunk[1:]] = &fstest.MapFile{Data: []byte("x")} }), ErrInvalidBuild},
		"chunk of another build": {alter(func(f fstest.MapFS) {
			f["_app/immutable/old.js"] = &fstest.MapFile{Data: []byte("x")}
		}), ErrInvalidBuild},
		"no script":          {testBuild(t, "<!doctype html><p>x"), ErrInvalidBuild},
		"two scripts":        {testBuild(t, testIndex+"<script>1</script>"), ErrInvalidBuild},
		"script file":        {testBuild(t, testIndex+`<script src="/x.js"></script>`), ErrInvalidBuild},
		"open script":        {testBuild(t, "<script>1"), ErrInvalidBuild},
		"script with a type": {testBuild(t, `<script type="module">1</script>`), ErrInvalidBuild},
		"inline style":       {testBuild(t, testIndex+`<p style="color:red">`), ErrInvalidBuild},
		"event handler":      {testBuild(t, testIndex+`<img onerror="x()">`), ErrInvalidBuild},
		"foreign source":     {testBuild(t, testIndex+`<link href="https://example.com/a.css">`), ErrInvalidBuild},
	}
	for name, tc := range cases {
		h, err := New(tc.files)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
			continue
		}
		w := ask(h, "GET", "/login")
		if w.Code != 200 || strings.Contains(w.Body.String(), "<script") || w.Header().Get("Content-Security-Policy") != basePolicy {
			t.Errorf("%s: fallback = %d %q %q", name, w.Code, w.Header().Get("Content-Security-Policy"), w.Body.String())
		}
		if w := ask(h, "GET", testChunk); w.Code != 404 {
			t.Errorf("%s: a file of a refused build = %d", name, w.Code)
		}
	}
}

// TestEmbeddedBuild accepts a missing console, because Go code builds without
// Node. A release sets ZEDHUB_REQUIRE_CONSOLE=1 and then needs a complete one.
func TestEmbeddedBuild(t *testing.T) {
	h, err := New(Files())
	switch {
	case errors.Is(err, ErrNotBuilt) && os.Getenv("ZEDHUB_REQUIRE_CONSOLE") != "1":
		if w := ask(h, "GET", "/"); !strings.Contains(w.Body.String(), "make console") {
			t.Fatalf("placeholder = %q", w.Body.String())
		}
	case err != nil:
		t.Fatal(err)
	default:
		if _, err := fs.Stat(Files(), "_app"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fs.Stat(Files(), placeholderFile); err != nil {
		t.Fatal("the placeholder is gone, so a checkout without a build would not compile")
	}
}

func FuzzStartScriptHash(f *testing.F) {
	f.Add([]byte(testIndex))
	f.Add([]byte("<script></script><SCRIPT>"))
	f.Add([]byte("</script><script>"))
	f.Fuzz(func(t *testing.T, index []byte) {
		hash, err := startScriptHash(index)
		if (err == nil) != (hash != "") {
			t.Fatalf("hash %q with error %v", hash, err)
		}
	})
}

func FuzzHandlerPath(f *testing.F) {
	files := fstest.MapFS{placeholderFile: {Data: []byte("x")}}
	h, _ := New(files)
	for _, p := range []string{"/", "/login", "/a/../b", "/api/v1", "/_app/x", "/\\", ""} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.Path = p
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 && w.Code != 404 {
			t.Fatalf("status %d", w.Code)
		}
		if w.Code == 200 && (strings.Contains(p+"/", "/../") || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/_app/")) {
			t.Fatalf("%q shows the page", p)
		}
	})
}
