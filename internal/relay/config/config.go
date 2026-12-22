// Package config loads the strict, root-owned configuration file used by
// zedhub-relay (P2-01, Q-P201-4).
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	// MaxConfigBytes bounds relay configuration parsing to 4 KiB (P2-01 section 13,
	// Q-P201-4, AB-04, initial value).
	MaxConfigBytes = 4 << 10
	// DefaultSTUNPort is the ADR-039 UDP STUN port (initial value).
	DefaultSTUNPort = 3478
)

var (
	// ErrInvalidConfig carries no input text or path because invalid input may
	// contain misplaced credentials (AB-21).
	ErrInvalidConfig = errors.New("invalid relay configuration")
	// ErrUnsupported reports that root-owned file checks are unavailable on this OS.
	ErrUnsupported = errors.New("root-owned relay configuration loading is unsupported on this operating system")
)

var broadcastV4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Config is the non-secret root-owned zedhub-relay configuration (Q-P201-4).
type Config struct {
	STUNListen []netip.AddrPort
}

// Parse decodes a bounded strict JSON relay configuration. Unknown and duplicate
// keys (including case-folded repeats) are refused (AB-04, AB-21, Q-P201-4).
func Parse(data []byte) (*Config, error) {
	if len(data) == 0 || len(data) > MaxConfigBytes {
		return nil, ErrInvalidConfig
	}
	if err := strictjson.Check(data); err != nil {
		return nil, ErrInvalidConfig
	}
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, ErrInvalidConfig
	}
	var rawListen json.RawMessage
	seen := make(map[string]struct{}, 1)
	for d.More() {
		keyTok, err := d.Token()
		if err != nil {
			return nil, ErrInvalidConfig
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrInvalidConfig
		}
		if _, dup := seen[key]; dup {
			return nil, ErrInvalidConfig
		}
		seen[key] = struct{}{}
		var val json.RawMessage
		if err := d.Decode(&val); err != nil {
			return nil, ErrInvalidConfig
		}
		switch key {
		case "stunListen":
			rawListen = val
		default:
			return nil, ErrInvalidConfig
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, ErrInvalidConfig
	}
	addrs, err := parseSTUNListen(rawListen)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	return &Config{STUNListen: addrs}, nil
}

// Load reads and validates a root-owned relay configuration file on Linux.
// On other operating systems it returns ErrUnsupported.
func Load(path string) (*Config, error) {
	return loadFile(path)
}

func parseSTUNListen(raw json.RawMessage) ([]netip.AddrPort, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, ErrInvalidConfig
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return nil, ErrInvalidConfig
	}
	if len(elems) < 1 || len(elems) > 2 {
		return nil, ErrInvalidConfig
	}
	out := make([]netip.AddrPort, 0, len(elems))
	var hasV4, hasV6 bool
	for _, elem := range elems {
		e := bytes.TrimSpace(elem)
		if len(e) == 0 || e[0] != '"' {
			return nil, ErrInvalidConfig
		}
		var s string
		if err := json.Unmarshal(e, &s); err != nil {
			return nil, ErrInvalidConfig
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || !validListenAddrPort(ap) {
			return nil, ErrInvalidConfig
		}
		if ap.Addr().Is4() {
			if hasV4 {
				return nil, ErrInvalidConfig
			}
			hasV4 = true
		} else if ap.Addr().Is6() {
			if hasV6 {
				return nil, ErrInvalidConfig
			}
			hasV6 = true
		} else {
			return nil, ErrInvalidConfig
		}
		out = append(out, ap)
	}
	return out, nil
}

func validListenAddrPort(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	a := ap.Addr()
	// Q-P201-10: reject IPv4-mapped IPv6 and zoned addresses; multicast and
	// broadcast addresses cannot serve unicast STUN replies.
	return !a.Is4In6() && a.Zone() == "" && !a.IsMulticast() && a != broadcastV4
}
