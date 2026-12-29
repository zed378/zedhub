package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/diag"
)

const (
	maxProxyConfigBytes   = 4 << 10
	maxProxyCredsBytes    = 1 << 10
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
	return diag.Redacted
}

// AB-21: all formatting verbs must hide endpoints and credential file paths.
func (c ProxyConfig) GoString() string           { return diag.Redacted }
func (c ProxyConfig) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }

// MarshalText keeps serialized diagnostics from exposing proxy routes (AB-21).
func (ProxyConfig) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue returns a credential-free slog attribute group (AB-21).
func (c ProxyConfig) LogValue() slog.Value {
	return slog.StringValue(diag.Redacted)
}

// ParseProxyCredentials accepts one bounded user:password line (ADR-093).
func ParseProxyCredentials(data []byte) (*ProxyCredentials, error) {
	if len(data) == 0 || len(data) > maxProxyCredsBytes {
		return nil, ErrInvalidProxyConfig
	}
	line := data
	if line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
	}
	separator := bytes.IndexByte(line, ':')
	if separator <= 0 || !validProxyCredentialPart(line[:separator]) || !validProxyCredentialPart(line[separator+1:]) {
		return nil, ErrInvalidProxyConfig
	}
	// Validate the byte slices before converting them to immutable strings. This
	// keeps malformed secret-bearing input on the bounded mutable buffer only.
	username := string(line[:separator])
	password := string(line[separator+1:])
	return NewBasicProxyCredentials(username, password)
}

func validProxyCredentialPart(data []byte) bool {
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r == utf8.RuneError && size == 1 || unicode.IsControl(r) {
			return false
		}
		data = data[size:]
	}
	return true
}

type proxyFileConfig struct {
	url             string
	credentialsFile string
}

// parseProxyFile checks decoded key names explicitly: encoding/json otherwise
// accepts duplicate and case-insensitive struct fields (ADR-093, AB-04).
func parseProxyFile(data []byte) (proxyFileConfig, error) {
	var cfg proxyFileConfig
	if len(data) == 0 || len(data) > maxProxyConfigBytes || !utf8.Valid(data) {
		return cfg, ErrInvalidProxyConfig
	}
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return cfg, ErrInvalidProxyConfig
	}
	seen := make(map[string]bool, 2)
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return cfg, ErrInvalidProxyConfig
		}
		key, ok := tok.(string)
		if !ok || seen[key] || (key != "url" && key != "credentialsFile") {
			return cfg, ErrInvalidProxyConfig
		}
		seen[key] = true
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil || len(raw) == 0 || raw[0] != '"' {
			return cfg, ErrInvalidProxyConfig
		}
		var value string
		// ADR-093/AB-04: JSON decoding replaces unpaired UTF-16 surrogates
		// with RuneError even when the source bytes are valid UTF-8.
		if err := json.Unmarshal(raw, &value); err != nil || value == "" || strings.ContainsRune(value, utf8.RuneError) || hasControlOrCRLF(value) {
			return cfg, ErrInvalidProxyConfig
		}
		if key == "url" {
			cfg.url = value
		} else {
			cfg.credentialsFile = value
		}
	}
	tok, err = d.Token()
	if err != nil || tok != json.Delim('}') {
		return cfg, ErrInvalidProxyConfig
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF || !seen["url"] {
		return cfg, ErrInvalidProxyConfig
	}
	return cfg, nil
}

// ParseProxyConfig decodes strict JSON and binds supplied credentials to the
// separate credentialsFile reference; no legacy fallback is allowed (ADR-093).
func ParseProxyConfig(data []byte, creds *ProxyCredentials) (*ProxyConfig, error) {
	cfg, err := parseProxyFile(data)
	if err != nil {
		return nil, err
	}
	scheme := ProxyAuthNone
	if cfg.credentialsFile != "" {
		if creds == nil || creds.authHeader() == "" {
			return nil, ErrInvalidProxyConfig
		}
		scheme = ProxyAuthBasic
	} else if creds != nil {
		return nil, ErrInvalidProxyConfig
	}
	return buildProxyConfig(cfg.url, scheme, creds)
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
	return dialHTTPConnect(ctx, cfg, targetAuthority, nil)
}

func dialHTTPConnect(ctx context.Context, cfg *ProxyConfig, targetAuthority string, onRawConn func(net.Conn) bool) (net.Conn, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: missing proxy config", ErrProxyConnectFailed)
	}
	if hasControlOrCRLF(targetAuthority) || targetAuthority == "" {
		return nil, fmt.Errorf("%w: invalid target authority", ErrProxyConnectFailed)
	}

	rawConn, err := bypass.Dialer(10*time.Second).DialContext(ctx, "tcp", cfg.ProxyAddr)
	if err != nil {
		return nil, ErrProxyConnectFailed
	}
	if onRawConn != nil && !onRawConn(rawConn) {
		_ = rawConn.Close()
		return nil, ErrProxyConnectFailed
	}

	conn := rawConn
	// ADR-050/AB-10: cancellation must interrupt CONNECT header I/O, not
	// merely wait for the socket deadline. Join the callback before handoff.
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
		close(cancelDone)
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	}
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

	if err := writeProxyRequest(conn, reqBuf.Bytes()); err != nil {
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

func writeProxyRequest(w io.Writer, request []byte) error {
	defer clear(request)
	if n, err := w.Write(request); err != nil || n != len(request) {
		return ErrProxyConnectFailed
	}
	return nil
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

func readProxyFile(r io.Reader, maxBytes int64) ([]byte, error) {
	// AB-21: one bounded allocation avoids discarded secret-bearing buffers
	// when fragmented reads cross io.ReadAll's growth boundary.
	data := make([]byte, maxBytes+1)
	n := 0
	var err error
	for n < len(data) {
		var read int
		read, err = r.Read(data[n:])
		n += read
		if err == io.EOF {
			err = nil
			break
		}
		if err != nil {
			break
		}
		if read == 0 {
			err = io.ErrNoProgress
			break
		}
	}
	if err != nil || int64(n) > maxBytes {
		// AB-21: partial or growing credential files must not leave discarded bytes.
		clear(data)
		return nil, errors.New("read proxy file")
	}
	return data[:n], nil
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
