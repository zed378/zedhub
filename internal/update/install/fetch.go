package install

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	// maxBundleBytes bounds manifest.json.sigstore.json reads (initial value).
	maxBundleBytes int64 = 1 << 20
	// maxRedirects bounds redirects within the same https origin (initial value).
	maxRedirects = 3
)

type releaseSource interface {
	ReadFile(ctx context.Context, name string, limit int64) ([]byte, error)
	OpenFile(ctx context.Context, name string, limit int64) (io.ReadCloser, error)
	Close() error
}

func openSource(ctx context.Context, source string, fs fileSystem, tlsCfg *tls.Config) (releaseSource, error) {
	if strings.HasPrefix(strings.ToLower(source), "http://") {
		return nil, ErrInsecureSource
	}
	if strings.HasPrefix(strings.ToLower(source), "https://") {
		return newHTTPSource(source, tlsCfg)
	}
	if strings.Contains(source, "://") {
		return nil, ErrInvalidSource
	}
	return newDirSource(source, fs)
}

type dirSource struct {
	dir string
	fs  fileSystem
}

func newDirSource(dir string, fs fileSystem) (releaseSource, error) {
	if err := checkNotSymlinkDir(fs, dir); err != nil {
		return nil, err
	}
	return &dirSource{dir: dir, fs: fs}, nil
}

func (s *dirSource) ReadFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isSafeBaseName(name) {
		return nil, ErrInvalidSource
	}
	p := filepath.Join(s.dir, name)
	info, err := s.fs.Lstat(p)
	if err != nil {
		return nil, ErrFetch
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return nil, ErrInvalidSource
	}
	return s.fs.ReadFileBounded(p, limit)
}

func (s *dirSource) OpenFile(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isSafeBaseName(name) {
		return nil, ErrInvalidSource
	}
	p := filepath.Join(s.dir, name)
	info, err := s.fs.Lstat(p)
	if err != nil {
		return nil, ErrFetch
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return nil, ErrInvalidSource
	}
	r, err := s.fs.OpenRead(p)
	if err != nil {
		return nil, ErrFetch
	}
	return &limitedReadCloser{r: io.LimitReader(r, limit+1), c: r}, nil
}

func (s *dirSource) Close() error { return nil }

type httpSource struct {
	base   *url.URL
	client *http.Client
}

func newHTTPSource(raw string, tlsCfg *tls.Config) (releaseSource, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, ErrInvalidSource
	}
	if !strings.EqualFold(u.Scheme, "https") {
		if strings.EqualFold(u.Scheme, "http") {
			return nil, ErrInsecureSource
		}
		return nil, ErrInvalidSource
	}
	if u.Host == "" || u.User != nil {
		return nil, ErrInvalidSource
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return nil, ErrInvalidSource
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS13}
	} else {
		tlsCfg = tlsCfg.Clone()
		tlsCfg.MinVersion = tls.VersionTLS13
	}

	baseHost := strings.ToLower(u.Host)
	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
		// The files are what the manifest says, never something unpacked.
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
		Proxy:                  http.ProxyFromEnvironment,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return ErrRedirectRefused
			}
			// Refuse any redirect that changes scheme or host (ADR-234).
			if !strings.EqualFold(req.URL.Scheme, "https") || !strings.EqualFold(req.URL.Host, baseHost) {
				return ErrRedirectRefused
			}
			return nil
		},
	}
	return &httpSource{base: u, client: client}, nil
}

func (s *httpSource) fileURL(name string) (string, error) {
	if !isSafeBaseName(name) {
		return "", ErrInvalidSource
	}
	u := *s.base
	u.Path = path.Join(s.base.Path, name)
	return u.String(), nil
}

func (s *httpSource) OpenFile(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
	target, err := s.fileURL(name)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, ErrInvalidSource
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirectRefused) {
			return nil, ErrRedirectRefused
		}
		// Never return raw *url.Error or proxy errors that may hold credentials or queries (AB-21).
		return nil, fmt.Errorf("%w: request failed for %s", ErrFetch, sanitizeURLForError(target))
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: unexpected status %d for %s", ErrFetch, resp.StatusCode, sanitizeURLForError(target))
	}
	return &limitedReadCloser{r: io.LimitReader(resp.Body, limit+1), c: resp.Body}, nil
}

func (s *httpSource) ReadFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	rc, err := s.OpenFile(ctx, name, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, ErrFetch
	}
	if int64(len(data)) > limit {
		return nil, ErrFetch
	}
	return data, nil
}

func (s *httpSource) Close() error {
	s.client.CloseIdleConnections()
	return nil
}

type limitedReadCloser struct {
	r io.Reader
	c io.Closer
}

func (l *limitedReadCloser) Read(p []byte) (int, error) { return l.r.Read(p) }
func (l *limitedReadCloser) Close() error               { return l.c.Close() }

func isSafeBaseName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return path.Base(name) == name && !strings.ContainsAny(name, `/\`)
}
