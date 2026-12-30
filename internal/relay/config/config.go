// Package config loads the strict, root-owned configuration file used by
// zedhub-relay (P2-01, Q-P201-4).
package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/netip"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	// MaxConfigBytes bounds relay configuration parsing to 4 KiB (P2-01 section 13,
	// Q-P201-4, AB-04, initial value).
	MaxConfigBytes = 4 << 10
	// DefaultSTUNPort is the ADR-039 UDP STUN port (initial value).
	DefaultSTUNPort = 3478
	// DefaultRelayPort is the ADR-039 TCP/TLS relay forwarding port (initial value).
	DefaultRelayPort = 443
)

var (
	// ErrInvalidConfig carries no input text or path because invalid input may
	// contain misplaced credentials (AB-21).
	ErrInvalidConfig = errors.New("invalid relay configuration")
	// ErrUnsupported reports that root-owned file checks are unavailable on this OS.
	ErrUnsupported = errors.New("root-owned relay configuration loading is unsupported on this operating system")
)

var broadcastV4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// FeedConfig holds the optional relay state feed settings (ADR-166).
type FeedConfig struct {
	RelayID       string
	ControllerID  string
	ControllerURL string
	CAFile        string
	rootCAs       *x509.CertPool
}

// RootCAs returns a clone of the CA bundle loaded by Load when CAFile is set.
// When CAFile is empty it returns (nil, nil) so Go verifies against system roots.
// When CAFile is set on an unloaded config it fails closed (AB-10).
func (f *FeedConfig) RootCAs() (*x509.CertPool, error) {
	if f == nil || f.CAFile == "" {
		return nil, nil
	}
	if f.rootCAs == nil {
		return nil, ErrInvalidConfig
	}
	return f.rootCAs.Clone(), nil
}

// RelayConfig holds the optional TCP/TLS forwarding listener settings
// (ADR-039, ADR-168, ADR-177, SC-P205-10). Callers load and validate the PEM
// files through internal/relay/certfile before listening. No UDP 3479 relay
// listener exists in Phase 2 (ADR-168).
type RelayConfig struct {
	Listen      []netip.AddrPort
	TLSCertFile string
	TLSKeyFile  string
}

// Config is the non-secret root-owned zedhub-relay configuration (Q-P201-4, ADR-166).
type Config struct {
	STUNListen    []netip.AddrPort
	MetricsListen netip.AddrPort
	// IdentityDir may be set without Feed: the controller assigns relayId only
	// after it is given the public key that --print-identity prints.
	IdentityDir string
	Feed        *FeedConfig
	Relay       *RelayConfig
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
	var (
		rawListen        json.RawMessage
		rawRelayID       json.RawMessage
		rawControllerID  json.RawMessage
		rawControllerURL json.RawMessage
		rawCAFile        json.RawMessage
		rawIdentityDir   json.RawMessage
		rawRelay         json.RawMessage
		rawMetrics       json.RawMessage
	)
	seen := make(map[string]struct{}, 8)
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
		case "relayId":
			rawRelayID = val
		case "controllerId":
			rawControllerID = val
		case "controllerUrl":
			rawControllerURL = val
		case "caFile":
			rawCAFile = val
		case "identityDir":
			rawIdentityDir = val
		case "relay":
			rawRelay = val
		case "metricsListen":
			rawMetrics = val
		default:
			return nil, ErrInvalidConfig
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, ErrInvalidConfig
	}
	addrs, err := parseListenAddrs(rawListen)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	var identityDir string
	if len(rawIdentityDir) != 0 {
		identityDir, err = parseRequiredString(rawIdentityDir)
		if err != nil || !validAbsolutePath(identityDir) {
			return nil, ErrInvalidConfig
		}
	}
	feedCfg, err := parseFeedConfig(rawRelayID, rawControllerID, rawControllerURL, rawCAFile)
	if err != nil || (feedCfg != nil && identityDir == "") {
		return nil, ErrInvalidConfig
	}
	relayCfg, err := parseRelayConfig(rawRelay)
	if err != nil || (relayCfg != nil && feedCfg == nil) {
		return nil, ErrInvalidConfig
	}
	var metricsListen netip.AddrPort
	if len(rawMetrics) != 0 {
		value, err := parseRequiredString(rawMetrics)
		if err != nil {
			return nil, ErrInvalidConfig
		}
		metricsListen, err = metrics.ParseListen(value)
		if err != nil {
			return nil, ErrInvalidConfig
		}
	}
	return &Config{STUNListen: addrs, MetricsListen: metricsListen, IdentityDir: identityDir, Feed: feedCfg, Relay: relayCfg}, nil
}

func parseRelayConfig(raw json.RawMessage) (*RelayConfig, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, ErrInvalidConfig
	}
	d := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := d.Token()
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, ErrInvalidConfig
	}
	var (
		rawListen   json.RawMessage
		rawCertFile json.RawMessage
		rawKeyFile  json.RawMessage
	)
	seen := make(map[string]struct{}, 3)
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
		case "listen":
			rawListen = val
		case "tlsCertFile":
			rawCertFile = val
		case "tlsKeyFile":
			rawKeyFile = val
		default:
			return nil, ErrInvalidConfig
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, ErrInvalidConfig
	}
	if len(rawListen) == 0 || len(rawCertFile) == 0 || len(rawKeyFile) == 0 {
		return nil, ErrInvalidConfig
	}
	listen, err := parseListenAddrs(rawListen)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	certFile, err := parseRequiredString(rawCertFile)
	if err != nil || !validAbsolutePath(certFile) {
		return nil, ErrInvalidConfig
	}
	keyFile, err := parseRequiredString(rawKeyFile)
	if err != nil || !validAbsolutePath(keyFile) {
		return nil, ErrInvalidConfig
	}
	// Refuse identical paths so certificate and private-key custody stay separate.
	if path.Clean(certFile) == path.Clean(keyFile) {
		return nil, ErrInvalidConfig
	}
	return &RelayConfig{
		Listen:      listen,
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
	}, nil
}

func parseFeedConfig(rawRelayID, rawControllerID, rawControllerURL, rawCAFile json.RawMessage) (*FeedConfig, error) {
	reqCount := 0
	for _, r := range []json.RawMessage{rawRelayID, rawControllerID, rawControllerURL} {
		if len(r) != 0 {
			reqCount++
		}
	}
	if reqCount == 0 {
		if len(rawCAFile) != 0 {
			return nil, ErrInvalidConfig
		}
		return nil, nil
	}
	if reqCount != 3 {
		return nil, ErrInvalidConfig
	}
	relayID, err := parseRequiredString(rawRelayID)
	if err != nil || controlproto.ValidateCanonicalUUID(relayID) != nil {
		return nil, ErrInvalidConfig
	}
	controllerID, err := parseRequiredString(rawControllerID)
	if err != nil || controlproto.ValidateOpaqueID(controllerID, 1, controlproto.MaxControllerIDBytes) != nil {
		return nil, ErrInvalidConfig
	}
	controllerURL, err := parseRequiredString(rawControllerURL)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if _, err := control.ParseControllerURL(controllerURL); err != nil {
		return nil, ErrInvalidConfig
	}
	var caFile string
	if len(rawCAFile) != 0 {
		caFile, err = parseRequiredString(rawCAFile)
		if err != nil || !validAbsolutePath(caFile) {
			return nil, ErrInvalidConfig
		}
	}
	return &FeedConfig{
		RelayID:       relayID,
		ControllerID:  controllerID,
		ControllerURL: controllerURL,
		CAFile:        caFile,
	}, nil
}

func parseRequiredString(raw json.RawMessage) (string, error) {
	e := bytes.TrimSpace(raw)
	if len(e) == 0 || e[0] != '"' {
		return "", ErrInvalidConfig
	}
	var s string
	if err := json.Unmarshal(e, &s); err != nil || s == "" || strings.IndexByte(s, 0) >= 0 || strings.ContainsRune(s, utf8.RuneError) {
		return "", ErrInvalidConfig
	}
	return s, nil
}

func validAbsolutePath(s string) bool {
	if !strings.HasPrefix(s, "/") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return false
		}
	}
	return path.Clean(s) != "/"
}

// Load reads and validates a root-owned relay configuration file on Linux.
// On other operating systems it returns ErrUnsupported.
func Load(path string) (*Config, error) {
	return loadFile(path)
}

func parseListenAddrs(raw json.RawMessage) ([]netip.AddrPort, error) {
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
