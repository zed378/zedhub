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

func TestAB04_ProxyJSONRejectsReplacementCharacters(t *testing.T) {
	creds, err := NewBasicProxyCredentials("agent", "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"url_high_surrogate", `{"url":"http://proxy.\ud800example"}`},
		{"url_low_surrogate", `{"url":"http://proxy.\udfffexample"}`},
		{"url_escaped_replacement", `{"url":"http://proxy.\ufffdexample"}`},
		{"url_literal_replacement", `{"url":"http://proxy.�example"}`},
		{"path_high_surrogate", `{"url":"http://proxy.example","credentialsFile":"/etc/\ud800creds"}`},
		{"path_low_surrogate", `{"url":"http://proxy.example","credentialsFile":"/etc/\udfffcreds"}`},
		{"path_escaped_replacement", `{"url":"http://proxy.example","credentialsFile":"/etc/\ufffdcreds"}`},
		{"path_literal_replacement", `{"url":"http://proxy.example","credentialsFile":"/etc/�creds"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseProxyFile([]byte(tc.input)); !errors.Is(err, ErrInvalidProxyConfig) {
				t.Fatalf("proxy file error = %v, want ErrInvalidProxyConfig", err)
			}
			var supplied *ProxyCredentials
			if strings.Contains(tc.input, "credentialsFile") {
				supplied = creds
			}
			if cfg, err := ParseProxyConfig([]byte(tc.input), supplied); cfg != nil || !errors.Is(err, ErrInvalidProxyConfig) {
				t.Fatalf("proxy config = %v, error = %v, want nil and ErrInvalidProxyConfig", cfg, err)
			}
		})
	}
}

func TestAB04_ProxyJSONPreservesValidSurrogatePairs(t *testing.T) {
	cfg, err := parseProxyFile([]byte(`{"url":"http://proxy.example","credentialsFile":"/etc/\ud83d\ude00creds"}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.credentialsFile != "/etc/😀creds" {
		t.Fatal("valid surrogate pair changed")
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
