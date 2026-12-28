// Package console serves the web console that is embedded in the controller
// (ADR-018, ADR-215). It has no access to accounts, sessions or the database.
package console

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	indexFile       = "index.html"
	placeholderFile = "placeholder.html"
	manifestFile    = "manifest.json"
	// immutablePrefix is where SvelteKit puts files with a hash in their name.
	immutablePrefix = "_app/immutable/"

	// responseTimeout is the write limit of the management API (initial value, AB-05).
	responseTimeout = 20 * time.Second

	basePolicy = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
)

// all: is needed because the default leaves out names that start with "_".
//
//go:embed all:dist
var embedded embed.FS

// ErrNotBuilt means that only the placeholder is embedded.
var ErrNotBuilt = errors.New("console: the console was not built")

// ErrInvalidBuild means that the embedded files do not belong together.
var ErrInvalidBuild = errors.New("console: invalid console build")

var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
}

type file struct {
	body         []byte
	contentType  string
	cacheControl string
}

// Handler serves the pages and files of one console build.
type Handler struct {
	files  map[string]file
	index  file
	policy string
}

// Files returns the embedded build.
func Files() fs.FS {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err) // The directory name is a constant.
	}
	return sub
}

// New reads and checks a build. With ErrNotBuilt or ErrInvalidBuild it still
// returns a handler, which shows the placeholder: a broken console must not stop
// the control service (ADR-215).
func New(files fs.FS) (*Handler, error) {
	h, err := load(files)
	if err == nil {
		return h, nil
	}
	body, readErr := fs.ReadFile(files, placeholderFile)
	if readErr != nil {
		body = []byte("<!doctype html><title>Zedhub</title><p>The console is not available.</p>")
	}
	return &Handler{index: htmlPage(body), policy: basePolicy}, err
}

func load(files fs.FS) (*Handler, error) {
	index, err := fs.ReadFile(files, indexFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotBuilt
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read index", ErrInvalidBuild)
	}
	raw, err := fs.ReadFile(files, manifestFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read manifest", ErrInvalidBuild)
	}
	var sums map[string]string
	if err := json.Unmarshal(raw, &sums); err != nil {
		return nil, fmt.Errorf("%w: decode manifest", ErrInvalidBuild)
	}

	h := &Handler{files: make(map[string]file, len(sums)), index: htmlPage(index)}
	err = fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || name == manifestFile || name == placeholderFile {
			return err
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		if sums[name] != hex.EncodeToString(sum[:]) {
			return fmt.Errorf("%q does not match the manifest", name)
		}
		delete(sums, name)
		if name == indexFile {
			return nil
		}
		contentType, ok := contentTypes[path.Ext(name)]
		if !ok {
			return fmt.Errorf("%q has a type that is not served", name)
		}
		cache := "no-store"
		if strings.HasPrefix(name, immutablePrefix) {
			cache = "public, max-age=31536000, immutable"
		}
		h.files["/"+name] = file{body: body, contentType: contentType, cacheControl: cache}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBuild, err)
	}
	if len(sums) != 0 {
		return nil, fmt.Errorf("%w: %d files are missing", ErrInvalidBuild, len(sums))
	}
	hash, err := startScriptHash(index)
	if err != nil {
		return nil, err
	}
	h.policy = basePolicy + "; script-src 'self' 'sha256-" + hash + "'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'"
	return h, nil
}

func htmlPage(body []byte) file {
	return file{body: body, contentType: contentTypes[".html"], cacheControl: "no-store"}
}

// startScriptHash returns the policy hash of the one inline script that starts
// the page. Any other script tag, or an inline style or event handler that the
// policy would block, makes the build invalid.
func startScriptHash(index []byte) (string, error) {
	const open, end = "<script>", "</script>"
	lower := bytes.ToLower(index)
	if bytes.Count(lower, []byte("<script")) != 1 || bytes.Count(lower, []byte("</script")) != 1 {
		return "", fmt.Errorf("%w: the page needs exactly one start script", ErrInvalidBuild)
	}
	start := bytes.Index(index, []byte(open))
	stop := bytes.Index(index, []byte(end))
	if start < 0 || stop < start+len(open) {
		return "", fmt.Errorf("%w: unexpected start script", ErrInvalidBuild)
	}
	outside := append(bytes.Clone(lower[:start]), lower[stop:]...)
	for _, blocked := range []string{"<style", " style=", " onload=", " onerror=", "javascript:", "http://", "https://"} {
		if bytes.Contains(outside, []byte(blocked)) {
			return "", fmt.Errorf("%w: the page contains %q", ErrInvalidBuild, blocked)
		}
	}
	sum := sha256.Sum256(index[start+len(open) : stop])
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A client that reads slowly must not hold the shared listener (AB-05).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(responseTimeout))
	header := w.Header()
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Cross-Origin-Opener-Policy", "same-origin")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")

	f, ok := h.lookup(r)
	if !ok {
		header.Set("Cache-Control", "no-store")
		header.Set("Content-Security-Policy", basePolicy)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		header.Set("Allow", "GET, HEAD")
		header.Set("Cache-Control", "no-store")
		header.Set("Content-Security-Policy", basePolicy)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	header.Set("Content-Security-Policy", h.policy)
	header.Set("Cache-Control", f.cacheControl)
	header.Set("Content-Type", f.contentType)
	header.Set("Content-Length", strconv.Itoa(len(f.body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(f.body)
	}
}

// lookup finds a file, or the page for an address that looks like a page.
func (h *Handler) lookup(r *http.Request) (file, bool) {
	name := r.URL.Path
	if f, ok := h.files[name]; ok && r.URL.RawPath == "" {
		return f, true
	}
	if name == "/" || name == "/"+indexFile {
		return h.index, true
	}
	if r.URL.RawPath != "" || !strings.HasPrefix(name, "/") || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") || strings.Contains(path.Base(name), ".") {
		return file{}, false
	}
	// A missing API route, probe or file must not look like a page.
	first, _, _ := strings.Cut(name[1:], "/")
	if first == "api" || first == "healthz" || first == "_app" || strings.HasPrefix(first, "zedhub.") {
		return file{}, false
	}
	return h.index, true
}
