package cli

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const maxControllerInputBytes = 2048 // Initial value, P1-12 controller input bound.

// normalizeController limits ADR-113 input to an HTTPS origin. Errors never
// include parser diagnostics, which may contain credentials or URLs (AB-21).
func normalizeController(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > maxControllerInputBytes {
		return "", ErrInvalidFlag
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] >= 0x7f {
			return "", ErrInvalidFlag
		}
	}
	// A trailing empty fragment is still forbidden (ADR-113).
	if strings.ContainsAny(raw, "?#") {
		return "", ErrInvalidFlag
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return "", ErrInvalidFlag
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "%") || strings.HasSuffix(u.Host, ":") {
		return "", ErrInvalidFlag
	}
	if strings.ContainsAny(u.Host, "[]:") && strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", ErrInvalidFlag
		}
		host = "[" + host + "]"
	} else if !controllerDNSHost(host) {
		return "", ErrInvalidFlag
	}
	if port := u.Port(); port != "" {
		for i := range len(port) {
			if port[i] < '0' || port[i] > '9' {
				return "", ErrInvalidFlag
			}
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", ErrInvalidFlag
		}
		host += ":" + strconv.FormatUint(n, 10)
	}
	origin := "https://" + host
	if len(origin) > maxControllerInputBytes {
		return "", ErrInvalidFlag
	}
	return origin, nil
}

// controllerDNSHost accepts ASCII DNS labels, including punycode, so ADR-113
// never relies on a platform-specific Unicode hostname conversion.
func controllerDNSHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return false
			}
		}
	}
	return true
}
