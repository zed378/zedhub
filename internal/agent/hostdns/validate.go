//go:build linux || windows || darwin

package hostdns

import (
	"net/netip"
	"strings"
)

const (
	maxInterfaceLen = 15
	maxDomainLen    = 253
	maxLabelLen     = 63
)

func validateConfig(cfg Config) error {
	if !validInterfaceName(cfg.Interface) {
		return errInvalidConfig
	}
	if !validLoopbackListen(cfg.Listen) {
		return errInvalidConfig
	}
	for _, d := range cfg.Domains {
		if !validRoutingDomain(d) {
			return errInvalidConfig
		}
	}
	return nil
}

func validInterfaceName(s string) bool {
	if len(s) == 0 || len(s) > maxInterfaceLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func validLoopbackListen(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	addr := ap.Addr()
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsLoopback() {
		return false
	}
	return true
}

func validRoutingDomain(s string) bool {
	if s == "." {
		return true
	}
	if len(s) == 0 || len(s) > maxDomainLen {
		return false
	}
	if strings.HasPrefix(s, "~") || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > maxLabelLen {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

func normalizeDomains(domains []string) []string {
	if len(domains) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}
