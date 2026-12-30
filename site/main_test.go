package main

import (
	"net/http"
	"net/http/httptest"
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

func TestSiteListensOnLoopbackOnly(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:80", ":80", "localhost:80", ""} {
		if err := run(t.Context(), listen); err == nil {
			t.Errorf("%q accepted", listen)
		}
	}
}
