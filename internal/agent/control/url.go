// Package control implements the agent's outbound TLS 1.3 gRPC control
// transport, explicit HTTP CONNECT client (ADR-050, ADR-081), bounded backoff,
// and Connect stream state machine (P1-06, ADR-067, ADR-083).
package control

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxControllerURLBytes = 2048
	defaultHTTPSPort      = 443
)

// ErrInvalidControllerURL reports an unsupported or malformed controller URL.
var ErrInvalidControllerURL = errors.New("invalid controller URL")

// ControllerEndpoint holds a validated, normalized controller HTTPS endpoint.
type ControllerEndpoint struct {
	Host   string
	Port   uint16
	Origin string
}

// Authority returns "host:port" suitable for TLS ServerName / HTTP CONNECT / gRPC authority.
func (e *ControllerEndpoint) Authority() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// ParseControllerURL validates and normalizes a controller HTTPS URL (ADR-039).
// Plaintext http://, userinfo, paths, queries, and fragments are rejected.
func ParseControllerURL(raw string) (*ControllerEndpoint, error) {
	if len(raw) == 0 || len(raw) > maxControllerURLBytes {
		return nil, fmt.Errorf("%w: length out of bounds", ErrInvalidControllerURL)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return nil, fmt.Errorf("%w: whitespace or control characters prohibited", ErrInvalidControllerURL)
		}
	}

	// url.Parse drops an empty "#" and "?" silently; refuse them in the raw text.
	if strings.ContainsAny(raw, "#?") {
		return nil, fmt.Errorf("%w: query and fragment prohibited", ErrInvalidControllerURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse error", ErrInvalidControllerURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: https scheme required", ErrInvalidControllerURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo prohibited", ErrInvalidControllerURL)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, fmt.Errorf("%w: query and fragment prohibited", ErrInvalidControllerURL)
	}
	if (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, fmt.Errorf("%w: path prohibited", ErrInvalidControllerURL)
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", ErrInvalidControllerURL)
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c > 0x7f || c == '%' || unicode.IsSpace(rune(c)) || unicode.IsControl(rune(c)) {
			return nil, fmt.Errorf("%w: invalid host character", ErrInvalidControllerURL)
		}
	}
	if strings.HasPrefix(u.Host, "[") || strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return nil, fmt.Errorf("%w: invalid IPv6 host", ErrInvalidControllerURL)
		}
	}

	port := uint16(defaultHTTPSPort)
	if p := u.Port(); p != "" {
		parsedPort, err := strconv.Atoi(p)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return nil, fmt.Errorf("%w: invalid port", ErrInvalidControllerURL)
		}
		port = uint16(parsedPort)
	}

	authority := net.JoinHostPort(host, strconv.Itoa(int(port)))
	return &ControllerEndpoint{
		Host:   host,
		Port:   port,
		Origin: "https://" + authority,
	}, nil
}
