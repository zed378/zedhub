// Package serve guards the controller command's existing composition against
// incomplete security configuration (P1-06, ADR-049, ADR-054, ADR-084).
package serve

import (
	"errors"
	"flag"
	"io"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/obs/metrics"
)

// ErrConfiguration never includes operator-provided paths or credentials (AB-21).
var ErrConfiguration = errors.New("invalid serve configuration")

// ValidateArgs validates the existing admin serve flags before privileged host
// access. Administration still owns database preparation, pepper verification,
// migrations, challenge construction and transport/publisher lifetime (P1-03).
func ValidateArgs(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var db, listen, identity, pepper, cert, key, ca, cidrs, source, relayKeyDir, totpKey, publicOrigin, metricsListen string
	var origin, mandatory, overwrite bool
	fs.StringVar(&db, "db", "/var/lib/zedhub/controller/controller.db", "")
	fs.StringVar(&listen, "listen", "127.0.0.1:8443", "")
	fs.StringVar(&identity, "controller-id", "", "")
	fs.StringVar(&pepper, "pepper-file", "", "")
	fs.StringVar(&cert, "tls-cert", "", "")
	fs.StringVar(&key, "tls-key", "", "")
	fs.StringVar(&ca, "origin-client-ca", "", "")
	fs.StringVar(&cidrs, "allowed-tunnel-cidr", "", "")
	fs.StringVar(&source, "source-attribution", "none", "")
	fs.BoolVar(&origin, "origin-mtls", false, "")
	fs.BoolVar(&mandatory, "mandatory-tunnel", false, "")
	fs.BoolVar(&overwrite, "cloudflare-overwrites-ip", false, "")
	fs.StringVar(&relayKeyDir, "relay-key-dir", "", "")
	fs.StringVar(&totpKey, "totp-key-file", "", "")
	fs.StringVar(&publicOrigin, "public-origin", "", "")
	fs.StringVar(&metricsListen, "metrics-listen", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return ErrConfiguration
	}
	if fs.NArg() != 0 {
		return ErrConfiguration
	}
	for _, required := range []string{db, listen, identity, pepper, cert, key} {
		if strings.TrimSpace(required) == "" {
			return ErrConfiguration
		}
	}
	if err := ValidateControllerIdentity(identity); err != nil {
		return err
	}
	// One without the other is a mistake that would silently leave the API off.
	if (totpKey == "") != (publicOrigin == "") {
		return ErrConfiguration
	}
	if publicOrigin != "" {
		if _, err := httpapi.ParseOrigin(publicOrigin); err != nil {
			return ErrConfiguration
		}
	}
	if metricsListen != "" {
		if _, err := metrics.ParseListen(metricsListen); err != nil {
			return ErrConfiguration
		}
	}
	if source != "none" && source != "direct-tcp" {
		return ErrConfiguration
	}
	if !origin {
		if mandatory || overwrite || ca != "" || cidrs != "" {
			return ErrConfiguration
		}
		return nil
	}
	// ADR-049 requires both verified mTLS and a restricted tunnel source set.
	if strings.TrimSpace(ca) == "" || cidrs == "" || !mandatory || source != "none" {
		return ErrConfiguration
	}
	for _, raw := range strings.Split(cidrs, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || p.Bits() == 0 {
			return ErrConfiguration
		}
	}
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || addr.Addr().IsUnspecified() || (!addr.Addr().IsLoopback() && !addr.Addr().IsPrivate()) {
		return ErrConfiguration
	}
	// Source headers remain ignored: selecting the dedicated client identity
	// from a multi-purpose private CA is not defined by ADR-084 (SG-17).
	if overwrite {
		return ErrConfiguration
	}
	return nil
}

// ValidateControllerIdentity preserves exact ADR-054 transcript bytes at both
// command and direct admin entrypoints; invalid identities are never normalized.
func ValidateControllerIdentity(identity string) error {
	if identity == "" || len(identity) > controlproto.MaxControllerIDBytes || !utf8.ValidString(identity) ||
		strings.TrimSpace(identity) != identity || strings.ContainsFunc(identity, unicode.IsControl) {
		return ErrConfiguration
	}
	return nil
}
