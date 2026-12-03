package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zed378/zedhub/internal/diag"
)

const (
	maxProxyConfigBytes   = 16 << 10
	maxProxyCredsBytes    = 4 << 10
	maxProxyResponseBytes = 16 << 10
)

var (
	// ErrInvalidProxyConfig reports malformed proxy config or unsupported schemes (ADR-081).
	ErrInvalidProxyConfig = errors.New("invalid proxy configuration")
	// ErrUnsupportedProxyConfig reports that OS-enforced root-owned proxy config loading
	// is unsupported on the current platform (00-GO-STANDARDS.md).
	ErrUnsupportedProxyConfig = errors.New("root-owned proxy config loading is unsupported on this operating system")
	// ErrProxyConnectFailed reports a proxy tunnel failure without leaking credentials (ADR-050, AB-10).
	ErrProxyConnectFailed = errors.New("http connect proxy tunnel failed")
)

// ProxyAuthScheme selects the explicit proxy authentication scheme (ADR-081).
type ProxyAuthScheme uint8

const (
	ProxyAuthNone ProxyAuthScheme = iota
	ProxyAuthBasic
)

func (s ProxyAuthScheme) String() string {
	switch s {
	case ProxyAuthNone:
		return "none"
	case ProxyAuthBasic:
		return "basic"
	default:
		return "unknown"
	}
}

// ProxyCredentials holds HTTP Basic proxy credentials behind two pointer levels
// so fmt/slog fallbacks cannot expose credential bytes even inside unexported
// struct fields (AB-21).
type ProxyCredentials struct {
	secret **proxySecretMaterial
}

type proxySecretMaterial struct {
	username    string
	password    string
	basicHeader string
}

// NewBasicProxyCredentials validates and wraps Basic proxy credentials.
func NewBasicProxyCredentials(username, password string) (*ProxyCredentials, error) {
	if username == "" || strings.ContainsRune(username, ':') {
		return nil, fmt.Errorf("%w: invalid proxy username", ErrInvalidProxyConfig)
	}
	if hasControlOrCRLF(username) || hasControlOrCRLF(password) {
		return nil, fmt.Errorf("%w: control characters prohibited in proxy credentials", ErrInvalidProxyConfig)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	mat := &proxySecretMaterial{
		username:    username,
		password:    password,
		basicHeader: "Basic " + encoded,
	}
	return &ProxyCredentials{secret: &mat}, nil
}

func (c *ProxyCredentials) authHeader() string {
	if c == nil || c.secret == nil || *c.secret == nil {
		return ""
	}
	return (*c.secret).basicHeader
}

// String redacts proxy credentials from formatting (AB-21).
func (ProxyCredentials) String() string { return diag.Redacted }

// GoString redacts proxy credentials from Go-syntax formatting (AB-21).
func (ProxyCredentials) GoString() string { return diag.Redacted }

// Format redacts proxy credentials for every fmt verb (AB-21).
func (ProxyCredentials) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText redacts proxy credentials during text serialization (AB-21).
func (ProxyCredentials) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts proxy credentials in slog output (AB-21).
func (ProxyCredentials) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

func (proxySecretMaterial) String() string   { return diag.Redacted }
func (proxySecretMaterial) GoString() string { return diag.Redacted }
func (proxySecretMaterial) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, diag.Redacted)
}
func (proxySecretMaterial) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }
func (proxySecretMaterial) LogValue() slog.Value         { return slog.StringValue(diag.Redacted) }

// ProxyConfig configures explicit HTTP CONNECT egress (ADR-050, ADR-081).
type ProxyConfig struct {
	ProxyURL        string
	ProxyScheme     string
	ProxyAddr       string
	ProxyHost       string
	AuthScheme      ProxyAuthScheme
	Credentials     *ProxyCredentials
	ProxyTLSRootCAs *x509.CertPool
}

// String returns a credential-free summary of ProxyConfig (AB-21).
func (c ProxyConfig) String() string {
	return fmt.Sprintf("ProxyConfig{addr=%s auth=%s}", c.ProxyAddr, c.AuthScheme.String())
}

// LogValue returns a credential-free slog attribute group (AB-21).
func (c ProxyConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("proxy_addr", c.ProxyAddr),
		slog.String("auth_scheme", c.AuthScheme.String()),
	)
}

// ParseProxyCredentials parses a bounded key=value credentials payload (ADR-081).
func ParseProxyCredentials(data []byte) (*ProxyCredentials, error) {
	if len(data) == 0 || len(data) > maxProxyCredsBytes {
		return nil, fmt.Errorf("%w: credentials size out of bounds", ErrInvalidProxyConfig)
	}
	var username, password string
	var sawUser, sawPass bool
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%w: malformed credentials line", ErrInvalidProxyConfig)
		}
		key := strings.TrimSpace(k)
		switch key {
		case "username":
			if sawUser {
				return nil, fmt.Errorf("%w: duplicate username", ErrInvalidProxyConfig)
			}
			username = strings.TrimSpace(v)
			sawUser = true
		case "password":
			if sawPass {
				return nil, fmt.Errorf("%w: duplicate password", ErrInvalidProxyConfig)
			}
			password = v
			sawPass = true
		default:
			return nil, fmt.Errorf("%w: unknown credentials key", ErrInvalidProxyConfig)
		}
	}
	if !sawUser || !sawPass {
		return nil, fmt.Errorf("%w: missing username or password", ErrInvalidProxyConfig)
	}
	return NewBasicProxyCredentials(username, password)
}

// ParseProxyConfig parses a bounded root-owned proxy config file (ADR-081).
func ParseProxyConfig(data []byte, creds *ProxyCredentials) (*ProxyConfig, error) {
	if len(data) == 0 || len(data) > maxProxyConfigBytes {
		return nil, fmt.Errorf("%w: proxy config size out of bounds", ErrInvalidProxyConfig)
	}
	var proxyURL string
	var authStr string
	var sawURL, sawAuth bool

	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%w: malformed config line", ErrInvalidProxyConfig)
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "proxy_url":
			if sawURL {
				return nil, fmt.Errorf("%w: duplicate proxy_url", ErrInvalidProxyConfig)
			}
			proxyURL = val
			sawURL = true
		case "auth_scheme":
			if sawAuth {
				return nil, fmt.Errorf("%w: duplicate auth_scheme", ErrInvalidProxyConfig)
			}
			authStr = strings.ToLower(val)
			sawAuth = true
		default:
			return nil, fmt.Errorf("%w: unknown proxy config key", ErrInvalidProxyConfig)
		}
	}
	if !sawURL {
		return nil, fmt.Errorf("%w: missing proxy_url", ErrInvalidProxyConfig)
	}
	if !sawAuth {
		authStr = "none"
	}

	var scheme ProxyAuthScheme
	switch authStr {
	case "none":
		if creds != nil {
			return nil, fmt.Errorf("%w: unexpected credentials for auth_scheme=none", ErrInvalidProxyConfig)
		}
		scheme = ProxyAuthNone
	case "basic":
		if creds == nil || creds.authHeader() == "" {
			return nil, fmt.Errorf("%w: basic auth requires credentials", ErrInvalidProxyConfig)
		}
		scheme = ProxyAuthBasic
	default:
		return nil, fmt.Errorf("%w: unsupported proxy auth scheme", ErrInvalidProxyConfig)
	}

	return buildProxyConfig(proxyURL, scheme, creds)
}

func buildProxyConfig(rawURL string, auth ProxyAuthScheme, creds *ProxyCredentials) (*ProxyConfig, error) {
	if len(rawURL) == 0 || len(rawURL) > maxControllerURLBytes || hasControlOrCRLF(rawURL) {
		return nil, fmt.Errorf("%w: invalid proxy URL", ErrInvalidProxyConfig)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: parse proxy URL", ErrInvalidProxyConfig)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: proxy scheme must be http or https", ErrInvalidProxyConfig)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: inline proxy credentials prohibited", ErrInvalidProxyConfig)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("%w: proxy URL path/query/fragment prohibited", ErrInvalidProxyConfig)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: empty proxy host", ErrInvalidProxyConfig)
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed < 1 || parsed > 65535 {
			return nil, fmt.Errorf("%w: invalid proxy port", ErrInvalidProxyConfig)
		}
		port = parsed
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	return &ProxyConfig{
		ProxyURL:    scheme + "://" + addr,
		ProxyScheme: scheme,
		ProxyAddr:   addr,
		ProxyHost:   host,
		AuthScheme:  auth,
		Credentials: creds,
	}, nil
}

// DialHTTPConnect opens a TCP (or TLS 1.3 for https:// proxies) connection to the
// explicit proxy, negotiates HTTP CONNECT to targetAuthority, and fails closed
// on any error with zero fallback to a direct connection (ADR-050, ADR-081).
func DialHTTPConnect(ctx context.Context, cfg *ProxyConfig, targetAuthority string) (net.Conn, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: missing proxy config", ErrProxyConnectFailed)
	}
	if hasControlOrCRLF(targetAuthority) || targetAuthority == "" {
		return nil, fmt.Errorf("%w: invalid target authority", ErrProxyConnectFailed)
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", cfg.ProxyAddr)
	if err != nil {
		return nil, ErrProxyConnectFailed
	}

	conn := rawConn
	if cfg.ProxyScheme == "https" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			ServerName: cfg.ProxyHost,
			RootCAs:    cfg.ProxyTLSRootCAs,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, ErrProxyConnectFailed
		}
		conn = tlsConn
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	var reqBuf bytes.Buffer
	reqBuf.WriteString("CONNECT ")
	reqBuf.WriteString(targetAuthority)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(targetAuthority)
	reqBuf.WriteString("\r\n")
	if cfg.AuthScheme == ProxyAuthBasic {
		hdr := cfg.Credentials.authHeader()
		if hdr == "" {
			_ = conn.Close()
			return nil, ErrProxyConnectFailed
		}
		reqBuf.WriteString("Proxy-Authorization: ")
		reqBuf.WriteString(hdr)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, ErrProxyConnectFailed
	}
	if err := ParseHTTPConnectResponse(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// ParseHTTPConnectResponse reads an HTTP CONNECT response up to \r\n\r\n
// without over-reading past the header boundary (preserving the subsequent TLS
// ClientHello/ServerHello bytes) and bounds total headers to 16 KiB (AB-04).
func ParseHTTPConnectResponse(r io.Reader) error {
	headerBytes, err := readHTTPHeaderBlock(r, maxProxyResponseBytes)
	if err != nil {
		return ErrProxyConnectFailed
	}
	lines := strings.Split(string(headerBytes), "\r\n")
	if len(lines) == 0 {
		return ErrProxyConnectFailed
	}
	statusLine := lines[0]
	if !strings.HasPrefix(statusLine, "HTTP/1.1 ") && !strings.HasPrefix(statusLine, "HTTP/1.0 ") {
		return ErrProxyConnectFailed
	}
	rest := statusLine[len("HTTP/1.1 "):]
	if len(rest) < 3 {
		return ErrProxyConnectFailed
	}
	codeStr := rest[:3]
	if codeStr != "200" {
		return ErrProxyConnectFailed
	}
	if len(rest) > 3 && rest[3] != ' ' {
		return ErrProxyConnectFailed
	}
	return nil
}

func readHTTPHeaderBlock(r io.Reader, limit int) ([]byte, error) {
	buf := make([]byte, 0, 256)
	var one [1]byte
	for len(buf) < limit {
		n, err := r.Read(one[:])
		if n > 0 {
			buf = append(buf, one[0])
			if len(buf) >= 4 && bytes.Equal(buf[len(buf)-4:], []byte("\r\n\r\n")) {
				return buf[:len(buf)-4], nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("proxy response header exceeded limit")
}

func hasControlOrCRLF(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
