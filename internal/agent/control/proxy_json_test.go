package control

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestAB04_ProxyJSONRejectsInvalidUTF8(t *testing.T) {
	for _, input := range []string{
		"{\"url\":\"http://proxy.\xffexample\"}",
		"{\"url\":\"http://proxy.example\",\"credentialsFile\":\"/etc/\xffcreds\"}",
	} {
		if _, err := parseProxyFile([]byte(input)); !errors.Is(err, ErrInvalidProxyConfig) {
			t.Fatalf("invalid UTF-8 proxy file: got %v, want ErrInvalidProxyConfig", err)
		}
		if cfg, err := ParseProxyConfig([]byte(input), nil); cfg != nil || !errors.Is(err, ErrInvalidProxyConfig) {
			t.Fatalf("invalid UTF-8 returned proxy configuration: cfg=%v err=%v", cfg, err)
		}
	}
}

func TestAB04_ProxyJSONContract(t *testing.T) {
	creds, err := ParseProxyCredentials([]byte("agent:synthetic:password\n"))
	if err != nil {
		t.Fatal("one-line credentials rejected")
	}
	if creds.authHeader() != "Basic "+base64.StdEncoding.EncodeToString([]byte("agent:synthetic:password")) {
		t.Fatal("credential bytes changed")
	}
	for _, input := range []string{`{"url":"http://proxy.example:3128"}`, `{"url":"https://proxy.example","credentialsFile":"/etc/zedhub/proxy.creds"}`} {
		var c *ProxyCredentials
		if strings.Contains(input, "credentialsFile") {
			c = creds
		}
		if _, err := ParseProxyConfig([]byte(input), c); err != nil {
			t.Fatalf("valid JSON rejected: %v", err)
		}
	}
	for _, input := range []string{
		`{"url":"http://proxy.example","url":"http://other.example"}`,
		`{"url":"http://proxy.example","u\u0072l":"http://other.example"}`,
		`{"url":"http://proxy.example","auth_scheme":"digest"}`,
		`{"url":"http://proxy.example","credentialsFile":null}`,
		`{"url":"http://proxy.example","credentialsFile":""}`,
		`{"url":"http://proxy.example","credentialsFile":3}`,
		`{"url":"http://proxy.example","credentialsFile":"/a","credentialsFile":"/b"}`,
		`{"URL":"http://proxy.example"}`, `null`, `[]`, `{}`, `{"url":null}`,
		`{"url":"http://proxy.example"} {}`, `{"url":"http://proxy.example"} trailing`,
		`proxy_url=http://proxy.example`, `{"url":"http://user:secret@proxy.example"}`,
		`{"url":"socks5://proxy.example"}`, `{"url":"http://proxy.example","credentialsFile":"/creds"}`,
		strings.Repeat(" ", 4097),
	} {
		if _, err := ParseProxyConfig([]byte(input), nil); err == nil {
			t.Fatal("invalid JSON accepted")
		}
	}
	if _, err := ParseProxyConfig([]byte(`{"url":"http://proxy.example"}`), creds); err == nil {
		t.Fatal("unreferenced credentials accepted")
	}
	valid := `{"url":"http://proxy.example"}`
	if _, err := ParseProxyConfig([]byte(valid+strings.Repeat(" ", 4096-len(valid))), nil); err != nil {
		t.Fatal("4 KiB boundary rejected")
	}
}

func TestAB04_ProxyCredentialsContract(t *testing.T) {
	for _, input := range []string{"agent:pass", "agent:pass\n", "agent:pass\r\n", "agent:", "agent: space "} {
		if _, err := ParseProxyCredentials([]byte(input)); err != nil {
			t.Fatal("valid credential line rejected")
		}
	}
	for _, input := range []string{"", ":pass", "agent", "username=agent\npassword=pass\n", "a:b\n\n", "a:b\nc:d", "a:b\r", "a:b\x00", "a:b\t", "a:" + strings.Repeat("x", 1023)} {
		if _, err := ParseProxyCredentials([]byte(input)); err == nil {
			t.Fatal("invalid credential line accepted")
		}
	}
	if _, err := ParseProxyCredentials([]byte("a:" + strings.Repeat("x", 1022))); err != nil {
		t.Fatal("1 KiB boundary rejected")
	}
}

func FuzzProxyJSON(f *testing.F) {
	f.Add([]byte(`{"url":"http://proxy.example"}`))
	f.Add([]byte(`{"url":"https://proxy.example","credentialsFile":"/etc/zedhub/creds"}`))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseProxyConfig(data, nil) })
}

func FuzzProxyCredentials(f *testing.F) {
	f.Add([]byte("agent:synthetic\n"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseProxyCredentials(data) })
}
