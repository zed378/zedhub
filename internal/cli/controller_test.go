package cli

import (
	"net/url"
	"strings"
	"testing"
)

func TestAB21_CLIControllerNormalization(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"controller.example.com", "https://controller.example.com"},
		{"host:8443", "https://host:8443"},
		{"HTTPS://Controller.Example.com/", "https://controller.example.com"},
		{"https://host:443", "https://host:443"},
		{"xn--bcher-kva.example", "https://xn--bcher-kva.example"},
		{"https://127.0.0.1:8443/", "https://127.0.0.1:8443"},
		{"https://[::1]:8443/", "https://[::1]:8443"},
	} {
		c, err := parseCommand([]string{"up", "--controller", tc.raw})
		if err != nil || c.controller != tc.want {
			t.Errorf("controller normalization failed for %q: got %q, err %v", tc.raw, c.controller, err)
		}
	}
}

func FuzzNormalizeController(f *testing.F) {
	for _, raw := range []string{"host", "host:8443", "https://host/", "https://[::1]", "https://user:password@host", "https://host#", "host\n", strings.Repeat("x", 2049)} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := normalizeController(raw)
		if err != nil {
			if err != ErrInvalidFlag || got != "" {
				t.Fatal("unsafe error or partially accepted controller")
			}
			return
		}
		u, err := url.Parse(got)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || strings.ContainsAny(got, "?#%") || len(got) > 2048 {
			t.Fatal("normalizer accepted a non-origin")
		}
		if again, err := normalizeController(got); err != nil || again != got {
			t.Fatal("normalization is not idempotent")
		}
	})
}

func TestAB21_CLIControllerInvalidForms(t *testing.T) {
	for _, raw := range []string{
		"", "http://host", "ftp://host", "//host", "https:host",
		"https://user:password@host", "host?", "host#", "https://host?", "https://host#",
		"https://host/path", "host/path", "https://host/%2f", "https://host//",
		"https://[fe80::1%25eth0]", "host:", "host:0", "host:65536", "host:abc",
		"https://host:", "https://[host]", "https://::1", "https:///host",
		"bücher.example", "host name", "host\n", "host\x00", "host\u0085",
		"https://host\\path", "-host.example", "host..example", "host_.example",
		strings.Repeat("a", 2049),
	} {
		if _, err := parseCommand([]string{"up", "--controller", raw}); err == nil {
			t.Error("invalid controller accepted")
		}
	}
}
