package main

import (
	"html"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestSiteAnswers(t *testing.T) {
	s, err := load(embedded)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		status       int
		mediaType    string
	}{
		{"GET", "/", 200, "text/html; charset=utf-8"},
		{"GET", "/id/", 200, "text/html; charset=utf-8"},
		{"HEAD", "/", 200, "text/html; charset=utf-8"},
		{"GET", "/site.css", 200, "text/css; charset=utf-8"},
		{"GET", "/img/social.png", 200, "image/png"},
		{"GET", "/robots.txt", 200, "text/plain; charset=utf-8"},
		{"GET", "/docs/", 200, "text/html; charset=utf-8"},
		{"GET", "/id/docs/quickstart/", 200, "text/html; charset=utf-8"},
		{"GET", "/docs/search.js", 200, "text/javascript; charset=utf-8"},
		{"GET", "/docs/cli", 301, ""},
		{"GET", "/docs/en/cli.html", 404, "text/html; charset=utf-8"},
		{"GET", "/id", 301, ""},
		{"GET", "/img/", 404, "text/html; charset=utf-8"},
		{"GET", "/index.html", 404, "text/html; charset=utf-8"},
		{"GET", "/../main.go", 404, "text/html; charset=utf-8"},
		{"GET", "/headers.example", 404, "text/html; charset=utf-8"},
		{"POST", "/", 405, ""},
	} {
		r := httptest.NewRequest(tc.method, "http://site.example.invalid/", nil)
		r.URL.Path = tc.path
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Content-Type") != tc.mediaType {
			t.Errorf("%s %s = %d %q", tc.method, tc.path, w.Code, w.Header().Get("Content-Type"))
		}
		if !strings.HasPrefix(w.Header().Get("Content-Security-Policy"), "default-src 'none'") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s lacks the headers", tc.method, tc.path)
		}
		if tc.method == "HEAD" && w.Body.Len() != 0 {
			t.Error("HEAD has a body")
		}
	}
	first := httptest.NewRecorder()
	s.ServeHTTP(first, httptest.NewRequest("GET", "/", nil))
	again := httptest.NewRequest("GET", "/", nil)
	again.Header.Set("If-None-Match", first.Header().Get("ETag"))
	w := httptest.NewRecorder()
	if s.ServeHTTP(w, again); w.Code != http.StatusNotModified {
		t.Errorf("unchanged page = %d", w.Code)
	}
}

// A browser may keep a style for hours, so a changed file needs a new address.
func TestAssetsHaveTheirHashInTheAddress(t *testing.T) {
	s, err := load(embedded)
	if err != nil {
		t.Fatal(err)
	}
	stamped := regexp.MustCompile(`(?:href|src)="[^"]*?([\w-]+\.(?:css|js))(?:\?v=([0-9a-f]{12}))?"`)
	for url, p := range s.pages {
		if p.mediaType != contentTypes[".html"] {
			continue
		}
		found := stamped.FindAllStringSubmatch(string(p.data), -1)
		if len(found) < 2 {
			t.Errorf("%s names %d styles and scripts", url, len(found))
		}
		for _, m := range found {
			known := false
			for name, file := range s.pages {
				known = known || strings.HasSuffix(name, "/"+m[1]) && m[2] != "" && strings.HasPrefix(file.etag, `"`+m[2])
			}
			if !known {
				t.Errorf("%s: %s has the wrong hash", url, m[0])
			}
		}
	}
}

func TestSiteListensOnLoopbackOnly(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:80", ":80", "localhost:80", ""} {
		if err := run(t.Context(), listen); err == nil {
			t.Errorf("%q accepted", listen)
		}
	}
}

var (
	hrefs  = regexp.MustCompile(`href="([^"]+)"`)
	blocks = regexp.MustCompile(`(?s)<pre><code>(.*?)</code></pre>`)
	codes  = regexp.MustCompile(`(?s)<code>(.*?)</code>`)
	digits = regexp.MustCompile(`\d+(?:[.,]\d+)*`)
	flags  = regexp.MustCompile(`(?:^|[\s\[])--([a-z][a-z0-9-]+)`)
	keys   = regexp.MustCompile(`"([a-zA-Z]+)":`)
	routes = regexp.MustCompile(`<tr><td><code>(/[^<]+)</code></td><td>([A-Z, ]+)</td>`)
)

// An operator who follows a page must not land on a dead link or a missing file.
func TestDocLinksResolve(t *testing.T) {
	s, err := load(embedded)
	if err != nil {
		t.Fatal(err)
	}
	const blob = "https://github.com/zed378/zedhub/"
	pages := 0
	for url, p := range s.pages {
		if !strings.Contains(url, "/docs/") || !strings.HasSuffix(url, "/") {
			continue
		}
		pages++
		for _, m := range hrefs.FindAllStringSubmatch(string(p.data), -1) {
			if rest, ok := strings.CutPrefix(m[1], blob); ok {
				_, file, inTree := strings.Cut(rest, "/main/")
				if _, err := os.Stat("../" + file); inTree && err != nil {
					t.Errorf("%s names the missing file %s", url, file)
				}
				continue
			}
			target, anchor, _ := strings.Cut(strings.TrimPrefix(m[1], "https://zedhub.zedth.my.id"), "#")
			target, _, _ = strings.Cut(target, "?")
			if target == "" {
				target = url
			}
			to, ok := s.pages[target]
			if !ok || anchor != "" && !strings.Contains(string(to.data), `id="`+anchor+`"`) {
				t.Errorf("%s links to the missing %s", url, m[1])
			}
		}
	}
	if pages != 28 {
		t.Errorf("%d documentation pages", pages)
	}
}

func TestDocLanguagesAgree(t *testing.T) {
	facts := func(body string) map[string][]string {
		sorted := func(re *regexp.Regexp, text string) []string {
			all := re.FindAllString(text, -1)
			slices.Sort(all)
			return all
		}
		var ids []string
		for _, m := range docHeading.FindAllStringSubmatch(body, -1) {
			ids = append(ids, m[1])
		}
		return map[string][]string{
			"source": docSource.FindStringSubmatch(body)[1:], "headings": ids, "blocks": blocks.FindAllString(body, -1),
			"links": sorted(hrefs, body), "codes": sorted(codes, body), "numbers": sorted(digits, plainText(body)),
		}
	}
	for _, g := range docGroups {
		for _, slug := range g.pages {
			en, err := embedded.ReadFile("docs/en/" + slug + ".html")
			if err != nil {
				t.Fatal(err)
			}
			id, err := embedded.ReadFile("docs/id/" + slug + ".html")
			if err != nil {
				t.Fatal(err)
			}
			want := facts(string(en))
			for part, got := range facts(string(id)) {
				if !slices.Equal(got, want[part]) {
					t.Errorf("%s: %s differ:\nen %q\nid %q", slug, part, want[part], got)
				}
			}
		}
	}
}

// The pages name options, settings and routes by hand, so the source is the check.
func TestDocsNameWhatTheSourceHas(t *testing.T) {
	var source strings.Builder
	for _, root := range []string{"../cmd", "../internal"} {
		if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
				return err
			}
			data, err := os.ReadFile(name)
			source.Write(data)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	api, err := os.ReadFile("../docs/API/01-MANAGEMENT-API.md")
	if err != nil {
		t.Fatal(err)
	}
	code, seen := source.String(), 0
	// Options of other programs, which the pages show in full commands.
	foreign := []string{"check", "install", "now", "form", "header", "data", "file", "detach", "cacert"}
	for _, g := range docGroups {
		for _, slug := range g.pages {
			raw, err := embedded.ReadFile("docs/en/" + slug + ".html")
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range codes.FindAllStringSubmatch(string(raw), -1) {
				text := html.UnescapeString(m[1])
				for _, f := range flags.FindAllStringSubmatch(text, -1) {
					seen++
					if !slices.Contains(foreign, f[1]) && !strings.Contains(code, `"`+f[1]+`"`) {
						t.Errorf("%s: no program has --%s", slug, f[1])
					}
				}
				for _, k := range keys.FindAllStringSubmatch(text, -1) {
					seen++
					if !strings.Contains(code, `json:"`+k[1]) && !strings.Contains(code, `"`+k[1]+`"`) {
						t.Errorf("%s: no message has the key %s", slug, k[1])
					}
				}
			}
			for _, m := range routes.FindAllStringSubmatch(string(raw), -1) {
				for _, method := range strings.Split(m[2], ", ") {
					seen++
					if !strings.Contains(string(api), "`"+method+" "+m[1]+"`") {
						t.Errorf("the API has no %s %s", method, m[1])
					}
				}
			}
		}
	}
	if seen < 100 {
		t.Errorf("only %d names checked", seen)
	}
}
