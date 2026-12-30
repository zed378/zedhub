// Command site serves the landing page and the documentation on loopback, behind a proxy that ends TLS (ADR-226).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path"
	"regexp"
	"strings"
	"syscall"
	"time"
)

//go:embed public docs home content headers.example
var embedded embed.FS

// The list is fixed, because a type from the host's tables could differ.
var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".png":   "image/png",
	".svg":   "image/svg+xml",
	".txt":   "text/plain; charset=utf-8",
	".woff2": "font/woff2",
}

type page struct {
	data      []byte
	mediaType string
	etag      string
}

type site struct {
	pages   map[string]page
	headers [][2]string
}

func (s *site) add(url, mediaType string, data []byte) {
	s.pages[url] = page{data: data, mediaType: mediaType, etag: fmt.Sprintf(`"%x"`, sha256.Sum256(data))}
}

func load(files fs.FS) (*site, error) {
	s := &site{pages: make(map[string]page)}
	raw, err := fs.ReadFile(files, "headers.example")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok {
			s.headers = append(s.headers, [2]string{strings.TrimSpace(name), strings.TrimSpace(value)})
		}
	}
	err = fs.WalkDir(files, "public", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		mediaType, ok := contentTypes[path.Ext(name)]
		if !ok {
			return errors.New("unexpected type of file in public")
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		url := strings.TrimPrefix(name, "public")
		if folder, ok := strings.CutSuffix(url, "index.html"); ok {
			url = folder
		}
		s.add(url, mediaType, data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	home, err := loadHome(files)
	if err != nil {
		return nil, err
	}
	for url, data := range home {
		s.add(url, contentTypes[".html"], data)
	}
	docs, err := loadDocs(files)
	if err != nil {
		return nil, err
	}
	for url, data := range docs {
		mediaType := contentTypes[".html"]
		if path.Ext(url) == ".js" {
			mediaType = contentTypes[".js"]
		}
		s.add(url, mediaType, data)
	}
	if s.pages["/"].data == nil || s.pages["/404.html"].data == nil {
		return nil, errors.New("a required page is missing")
	}
	if err := s.stamp(); err != nil {
		return nil, err
	}
	return s, nil
}

var assets = regexp.MustCompile(`(href|src)="([^":?]+\.(?:css|js))"`)

// stamp puts a hash of the content into the address of every style and script.
// The proxy makes browsers keep those files for hours, longer than our headers
// ask for, so a new page would otherwise appear with the old styles.
func (s *site) stamp() error {
	var missing error
	for url, p := range s.pages {
		if p.mediaType != contentTypes[".html"] {
			continue
		}
		data := assets.ReplaceAllFunc(p.data, func(match []byte) []byte {
			m := assets.FindSubmatch(match)
			target := string(m[2])
			if !strings.HasPrefix(target, "/") {
				target = path.Join(url[:strings.LastIndex(url, "/")+1], target)
			}
			file, ok := s.pages[target]
			if !ok {
				missing = fmt.Errorf("%s names the missing file %s", url, target)
				return match
			}
			return fmt.Appendf(nil, `%s="%s?v=%s"`, m[1], m[2], file.etag[1:13])
		})
		s.add(url, p.mediaType, data)
	}
	return missing
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	for _, header := range s.headers {
		h.Set(header[0], header[1])
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	p, ok := s.pages[r.URL.Path]
	if !ok {
		// The links of a page are relative to its folder.
		if _, folder := s.pages[r.URL.Path+"/"]; folder && r.URL.Path != "" {
			h.Set("Location", r.URL.Path+"/")
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		missing := s.pages["/404.html"]
		h.Set("Content-Type", missing.mediaType)
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		if r.Method == http.MethodGet {
			_, _ = w.Write(missing.data)
		}
		return
	}
	h.Set("Content-Type", p.mediaType)
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("ETag", p.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(p.data))
}

func run(ctx context.Context, listen string) error {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() {
		return errors.New("listen needs a loopback address and a port")
	}
	handler, err := load(embedded)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr.String())
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	fmt.Println("site: listening on", l.Addr())
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return server.Shutdown(stop)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:4187", "loopback address and port")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, *listen); err != nil {
		fmt.Fprintln(os.Stderr, "site:", err)
		os.Exit(1)
	}
}
