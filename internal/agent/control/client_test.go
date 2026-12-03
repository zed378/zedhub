package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestParseControllerURL(t *testing.T) {
	ep, err := ParseControllerURL("https://Ctrl.Example.TEST")
	if err != nil {
		t.Fatalf("ParseControllerURL valid failed: %v", err)
	}
	if ep.Host != "ctrl.example.test" || ep.Port != 443 || ep.Origin != "https://ctrl.example.test:443" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}

	ep6, err := ParseControllerURL("https://[2001:DB8::1]:8443/")
	if err != nil {
		t.Fatalf("ParseControllerURL IPv6 failed: %v", err)
	}
	if ep6.Host != "2001:db8::1" || ep6.Port != 8443 || ep6.Origin != "https://[2001:db8::1]:8443" {
		t.Fatalf("unexpected IPv6 endpoint: %+v", ep6)
	}

	bad := []string{
		"",
		"http://ctrl.example.test",
		"https://user:pass@ctrl.example.test",
		"https://ctrl.example.test/api/v1",
		"https://ctrl.example.test?foo=bar",
		"https://ctrl.example.test#frag",
		"https://ctrl.example.test:0",
		"https://ctrl.example.test:99999",
		" https://ctrl.example.test",
	}
	for _, raw := range bad {
		if _, err := ParseControllerURL(raw); err == nil {
			t.Fatalf("accepted invalid controller URL %q", raw)
		}
	}
}

func TestProxyCredentialsRedaction(t *testing.T) {
	secret := "SYNTHETIC_SECRET_proxy_pass_123"
	creds, err := NewBasicProxyCredentials("agent-proxy", secret)
	if err != nil {
		t.Fatalf("NewBasicProxyCredentials failed: %v", err)
	}
	cfg, err := ParseProxyConfig([]byte("proxy_url=http://127.0.0.1:8080\nauth_scheme=basic\n"), creds)
	if err != nil {
		t.Fatalf("ParseProxyConfig failed: %v", err)
	}

	// Ensure even unexported structs containing creds never print the secret (AB-21).
	type holder struct {
		c *ProxyConfig
	}
	h := holder{c: cfg}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("proxy", "creds", creds, "cfg", cfg)

	outputs := []string{
		fmt.Sprint(creds),
		fmt.Sprintf("%+v", creds),
		fmt.Sprintf("%#v", creds),
		fmt.Sprintf("%+v", h),
		buf.String(),
	}
	for _, out := range outputs {
		if strings.Contains(out, secret) || strings.Contains(out, "agent-proxy") {
			t.Fatalf("secret leaked in formatted output: %s", out)
		}
		if err := diag.ScanForSecretPatterns(strings.NewReader(out)); err != nil {
			t.Fatalf("secret scanner failed on proxy output: %v", err)
		}
	}
}

func TestParseProxyConfigADR081(t *testing.T) {
	creds, err := NewBasicProxyCredentials("u", "p")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseProxyConfig([]byte("proxy_url=http://proxy.internal:3128\nauth_scheme=none\n"), nil); err != nil {
		t.Fatalf("valid none proxy config rejected: %v", err)
	}
	if _, err := ParseProxyConfig([]byte("proxy_url=http://proxy.internal:3128\nauth_scheme=basic\n"), creds); err != nil {
		t.Fatalf("valid basic proxy config rejected: %v", err)
	}

	bad := []struct {
		cfg   string
		creds *ProxyCredentials
	}{
		{"proxy_url=socks5://proxy.internal:1080\nauth_scheme=none\n", nil},
		{"proxy_url=http://user:pass@proxy.internal:3128\nauth_scheme=none\n", nil},
		{"proxy_url=http://proxy.internal:3128\nauth_scheme=digest\n", creds},
		{"proxy_url=http://proxy.internal:3128\nauth_scheme=ntlm\n", creds},
		{"proxy_url=http://proxy.internal:3128\nauth_scheme=basic\n", nil},
		{"proxy_url=http://proxy.internal:3128\nauth_scheme=none\n", creds},
		{"unknown_key=1\n", nil},
	}
	for _, tc := range bad {
		if _, err := ParseProxyConfig([]byte(tc.cfg), tc.creds); err == nil {
			t.Fatalf("accepted invalid proxy config %q", tc.cfg)
		}
	}
}

func TestParseHTTPConnectResponse(t *testing.T) {
	if err := ParseHTTPConnectResponse(strings.NewReader("HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n")); err != nil {
		t.Fatalf("valid 200 CONNECT rejected: %v", err)
	}
	bad := []string{
		"",
		"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
		"HTTP/1.1 403 Forbidden\r\n\r\n",
		"HTTP/1.1 502 Bad Gateway\r\n\r\n",
		"GARBAGE\r\n\r\n",
		"HTTP/1.1 200 OK\r\n" + strings.Repeat("X-Pad: a\r\n", 2000) + "\r\n",
	}
	for _, raw := range bad {
		if err := ParseHTTPConnectResponse(strings.NewReader(raw)); err == nil {
			t.Fatalf("accepted invalid CONNECT response %q", raw[:min(len(raw), 40)])
		}
	}
}

func TestNextBackoffADR046(t *testing.T) {
	for attempt := 0; attempt < 20; attempt++ {
		capDur := controlproto.ReconnectBackoffInitial << min(attempt, 6)
		if capDur > controlproto.ReconnectBackoffMax {
			capDur = controlproto.ReconnectBackoffMax
		}
		d := NextBackoff(attempt)
		if d < 0 || d > capDur {
			t.Fatalf("NextBackoff(%d) = %v outside [0, %v]", attempt, d, capDur)
		}
	}
}

func TestClientFailClosedWithoutSeams(t *testing.T) {
	_, err := NewClient(ClientConfig{
		ControllerURL: "https://controller.test:443",
	})
	if err == nil {
		t.Fatal("NewClient succeeded without Authenticator and NetmapHandler")
	}

	_, err = NewClient(ClientConfig{
		ControllerURL: "http://controller.test:443",
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err == nil {
		t.Fatal("NewClient accepted plaintext http:// URL")
	}
}

type noopAuthenticator struct{}

func (noopAuthenticator) PrepareChallenge(context.Context, controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	return nil, errors.New("not implemented")
}

func (noopAuthenticator) SignChallenge(context.Context, controlproto.ProtocolVersion, *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	return nil, errors.New("not implemented")
}

func (noopAuthenticator) OnAuthenticated(context.Context, *controlv1.ControllerMessage) error {
	return errors.New("not implemented")
}

type noopNetmapHandler struct{}

func (noopNetmapHandler) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return nil, errors.New("not implemented")
}

func (noopNetmapHandler) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error {
	return errors.New("not implemented")
}

func FuzzParseControllerURL(f *testing.F) {
	f.Add("https://controller.example:443")
	f.Add("http://controller.example")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		ep, err := ParseControllerURL(raw)
		if err != nil {
			return
		}
		if !strings.HasPrefix(ep.Origin, "https://") || ep.Port == 0 {
			t.Fatalf("invalid normalized origin: %+v", ep)
		}
	})
}

func FuzzParseProxyConfig(f *testing.F) {
	f.Add([]byte("proxy_url=http://127.0.0.1:8080\nauth_scheme=none\n"))
	f.Add([]byte("proxy_url=socks5://127.0.0.1:1080\nauth_scheme=none\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseProxyConfig(data, nil)
	})
}

func FuzzParseHTTPConnectResponse(f *testing.F) {
	f.Add("HTTP/1.1 200 Connection Established\r\n\r\n")
	f.Add("HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = ParseHTTPConnectResponse(strings.NewReader(raw))
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ = time.Second
