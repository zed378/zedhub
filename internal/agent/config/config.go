// Package config loads the root-owned configuration used by zedhubd.
package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/subnet"
)

const (
	// ADR-097 bounds configuration parsing to 4 KiB (AB-04).
	maxConfigBytes = 4 << 10
	// DefaultListenPort is the ADR-097 UDP bind port when omitted.
	DefaultListenPort = 51820
	// DefaultInterfaceName is the managed Linux tunnel name (ADR-104).
	DefaultInterfaceName  = "zedhub0"
	maxInterfaceNameBytes = 15
	// DefaultDNSListen is the loopback address of the resolver (ADR-209, initial value).
	DefaultDNSListen = "127.0.0.55:53"
)

// Ways to change the resolver of the host (ADR-209). With DNSModeNone the
// resolver still answers, but the agent does not touch the host.
const (
	DNSModeAuto     = "auto"
	DNSModeResolved = "systemd-resolved"
	DNSModeFile     = "resolv.conf"
	DNSModeNone     = "none"
)

// Address families of an exit offer.
const (
	FamilyIPv4 = "ipv4"
	FamilyIPv6 = "ipv6"
)

var ErrInvalidConfig = errors.New("invalid agent configuration")

// Config is the non-secret root-owned zedhubd configuration.
type Config struct {
	ControllerURL string `json:"controllerURL,omitempty"`
	ControllerID  string `json:"controllerID"`
	CAFile        string `json:"caFile"`
	RelayCAFile   string `json:"relayCAFile,omitempty"`
	ProxyFile     string `json:"proxyFile,omitempty"`
	StateDir      string `json:"stateDir,omitempty"`
	OperatorGroup string `json:"operatorGroup,omitempty"`
	ListenPort    uint16 `json:"listenPort"`
	InterfaceName string `json:"interfaceName,omitempty"`
	PortMapping   bool   `json:"portMapping"` // default true (ADR-187)
	// DNSMode and DNSListen control internal DNS on this host (ADR-209).
	DNSMode   string `json:"dnsMode,omitempty"`
	DNSListen string `json:"dnsListen,omitempty"`
	// AdvertiseRoutes are the prefixes behind this node in ascending order. An
	// administrator approves each one before it has an effect (ADR-214).
	AdvertiseRoutes []netip.Prefix `json:"advertiseRoutes,omitempty"`
	// AdvertiseExit offers this node as an exit for "ipv4", "ipv6" or both. An
	// administrator approves each family before it has an effect (ADR-216).
	AdvertiseExit []string `json:"advertiseExit,omitempty"`

	rootCAs      *x509.CertPool
	relayRootCAs *x509.CertPool
}

// Parse decodes a bounded strict JSON configuration. Values are never included
// in errors because paths can point at credential-bearing files (AB-21).
func Parse(data []byte) (*Config, error) {
	if len(data) == 0 || len(data) > maxConfigBytes || !utf8.Valid(data) {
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
	var raw struct {
		ControllerURL json.RawMessage
		ControllerID  json.RawMessage
		CAFile        json.RawMessage
		RelayCAFile   json.RawMessage
		ProxyFile     json.RawMessage
		StateDir      json.RawMessage
		OperatorGroup json.RawMessage
		ListenPort    json.RawMessage
		InterfaceName json.RawMessage
		PortMapping   json.RawMessage
		DNSMode       json.RawMessage
		DNSListen     json.RawMessage
		Routes        json.RawMessage
		Exit          json.RawMessage
	}
	seen := make(map[string]struct{}, 14)
	for d.More() {
		keyToken, err := d.Token()
		if err != nil {
			return nil, ErrInvalidConfig
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, ErrInvalidConfig
		}
		if _, ok := seen[key]; ok {
			return nil, ErrInvalidConfig
		}
		seen[key] = struct{}{}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, ErrInvalidConfig
		}
		switch key {
		case "controllerURL":
			raw.ControllerURL = value
		case "controllerID":
			raw.ControllerID = value
		case "caFile":
			raw.CAFile = value
		case "relayCAFile":
			raw.RelayCAFile = value
		case "proxyFile":
			raw.ProxyFile = value
		case "stateDir":
			raw.StateDir = value
		case "operatorGroup":
			raw.OperatorGroup = value
		case "listenPort":
			raw.ListenPort = value
		case "interfaceName":
			raw.InterfaceName = value
		case "portMapping":
			raw.PortMapping = value
		case "dnsMode":
			raw.DNSMode = value
		case "dnsListen":
			raw.DNSListen = value
		case "advertiseRoutes":
			raw.Routes = value
		case "advertiseExit":
			raw.Exit = value
		default:
			return nil, ErrInvalidConfig
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, ErrInvalidConfig
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return nil, ErrInvalidConfig
	}
	var cfg Config
	if cfg.ControllerURL, err = optionalString(raw.ControllerURL); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.ControllerID, err = requiredString(raw.ControllerID); err != nil {
		return nil, ErrInvalidConfig
	}
	// ADR-054 binds the exact configured opaque identity bytes; do not normalize.
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, controlproto.MaxControllerIDBytes); err != nil {
		return nil, ErrInvalidConfig
	}
	cfg.ListenPort = DefaultListenPort
	if len(raw.ListenPort) != 0 {
		var port uint16
		if err := json.Unmarshal(raw.ListenPort, &port); err != nil || port == 0 {
			return nil, ErrInvalidConfig
		}
		cfg.ListenPort = port
	}
	switch string(raw.PortMapping) {
	case "", "true":
		cfg.PortMapping = true
	case "false":
	default:
		return nil, ErrInvalidConfig // also null, which must not mean a default
	}
	if cfg.DNSMode, err = optionalString(raw.DNSMode); err != nil {
		return nil, ErrInvalidConfig
	}
	switch cfg.DNSMode {
	case "":
		cfg.DNSMode = DNSModeAuto
	case DNSModeAuto, DNSModeResolved, DNSModeFile, DNSModeNone:
	default:
		return nil, ErrInvalidConfig
	}
	if cfg.DNSListen, err = optionalString(raw.DNSListen); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.DNSListen == "" {
		cfg.DNSListen = DefaultDNSListen
	}
	if !validDNSListen(cfg.DNSListen) {
		return nil, ErrInvalidConfig
	}
	if cfg.AdvertiseRoutes, err = advertisedRoutes(raw.Routes); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.AdvertiseExit, err = advertisedExit(raw.Exit); err != nil {
		return nil, ErrInvalidConfig
	}
	cfg.InterfaceName = DefaultInterfaceName
	if len(raw.InterfaceName) != 0 {
		if cfg.InterfaceName, err = requiredString(raw.InterfaceName); err != nil || !validInterfaceName(cfg.InterfaceName) {
			return nil, ErrInvalidConfig
		}
	}
	if cfg.CAFile, err = requiredString(raw.CAFile); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.RelayCAFile, err = optionalString(raw.RelayCAFile); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.ProxyFile, err = optionalString(raw.ProxyFile); err != nil {
		return nil, ErrInvalidConfig
	}
	cfg.StateDir, err = optionalString(raw.StateDir)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	cfg.OperatorGroup, err = optionalString(raw.OperatorGroup)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.ControllerURL != "" {
		if _, err := control.ParseControllerURL(cfg.ControllerURL); err != nil {
			return nil, ErrInvalidConfig
		}
	}
	if !validAbsolutePath(cfg.CAFile) || (cfg.RelayCAFile != "" && !validAbsolutePath(cfg.RelayCAFile)) || !validAbsolutePath(cfg.StateDir) || (cfg.ProxyFile != "" && !validAbsolutePath(cfg.ProxyFile)) || !validGroup(cfg.OperatorGroup) {
		return nil, ErrInvalidConfig
	}
	return &cfg, nil
}

// Load reads and validates a root-owned configuration file and its ADR-102 CA
// bundle. Parse alone does not establish trust (AB-10).
func Load(path string) (*Config, error) { return loadFile(path) }

// RootCAs returns a copy of the trust bundle validated by Load, so callers
// cannot change another consumer's trust (ADR-102). Unloaded configurations
// fail explicitly instead of supplying nil roots and implicit system trust.
func (c *Config) RootCAs() (*x509.CertPool, error) {
	if c == nil || c.rootCAs == nil {
		return nil, ErrInvalidConfig
	}
	return c.rootCAs.Clone(), nil
}

// RelayRootCAs returns a copy of the optional relay trust bundle validated by
// Load (ADR-177, OD-P205-07). When RelayCAFile is omitted, it returns (nil, nil)
// so callers verify relays against OS system roots. When RelayCAFile is set
// without a loaded bundle, it fails closed instead of falling back to system roots.
func (c *Config) RelayRootCAs() (*x509.CertPool, error) {
	if c == nil {
		return nil, ErrInvalidConfig
	}
	if c.RelayCAFile == "" {
		return nil, nil
	}
	if c.relayRootCAs == nil {
		return nil, ErrInvalidConfig
	}
	return c.relayRootCAs.Clone(), nil
}

func requiredString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", ErrInvalidConfig
	}
	var s string
	// AB-04/AB-21: JSON repairs unpaired surrogate escapes to RuneError.
	if err := json.Unmarshal(raw, &s); err != nil || s == "" || strings.IndexByte(s, 0) >= 0 || strings.ContainsRune(s, utf8.RuneError) {
		return "", ErrInvalidConfig
	}
	return s, nil
}

func optionalString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	return requiredString(raw)
}

// validDNSListen accepts numeric loopback only: the resolver has no access
// control, so no other address may reach it (ADR-209, AB-17).
func validDNSListen(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.Port() != 0 && ap.Addr().IsLoopback() && ap.Addr().Zone() == "" && !ap.Addr().Is4In6()
}

// advertisedRoutes accepts any order, unlike the protocol. The controller also
// refuses an overlap with the overlay, which is not known here.
func advertisedRoutes(raw json.RawMessage) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var list []*string
	if err := json.Unmarshal(raw, &list); err != nil || list == nil || len(list) > subnet.MaxPerNode {
		return nil, ErrInvalidConfig
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if s == nil {
			return nil, ErrInvalidConfig
		}
		p, err := subnet.Parse(*s)
		if err != nil || subnet.Overlaps(p, out) {
			return nil, ErrInvalidConfig
		}
		out = append(out, p)
	}
	slices.SortFunc(out, subnet.Compare)
	return out, nil
}

// OffersExit reports whether this node offers to be an exit for a family.
func (c *Config) OffersExit(family string) bool { return slices.Contains(c.AdvertiseExit, family) }

func advertisedExit(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var list []*string
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return nil, ErrInvalidConfig
	}
	var out []string
	for _, s := range list {
		if s == nil || *s != FamilyIPv4 && *s != FamilyIPv6 || slices.Contains(out, *s) {
			return nil, ErrInvalidConfig
		}
		out = append(out, *s)
	}
	slices.Sort(out)
	return out, nil
}

func validAbsolutePath(s string) bool {
	// Windows gets both forms here. Loading then refuses a path without a drive.
	return (strings.HasPrefix(s, "/") || filepath.IsAbs(s)) && !strings.ContainsAny(s, "\r\n\t")
}

func validGroup(s string) bool {
	if s == "" || len(s) > 255 || strings.ContainsAny(s, "/\\\r\n\t ") {
		return s == ""
	}
	return true
}

// validInterfaceName applies the stable ASCII subset accepted by the Linux
// filter and WireGuard adapters. Keeping validation here prevents an unsafe
// or incompatible name reaching either consumer (ADR-104).
func validInterfaceName(s string) bool {
	if len(s) == 0 || len(s) > maxInterfaceNameBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// LoadProxy parses the explicitly configured proxy using the control package's
// bounded parser. No direct fallback is introduced here (ADR-081).
func (c *Config) LoadProxy() (*control.ProxyConfig, error) {
	if c == nil || c.ProxyFile == "" {
		return nil, nil
	}
	return control.LoadProxyConfig(c.ProxyFile, "")
}
