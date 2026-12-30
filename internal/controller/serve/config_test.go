package serve

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

func TestAB10_ServeConfiguration(t *testing.T) {
	base := []string{"--db=db", "--listen=127.0.0.1:8443", "--controller-id=controller.example", "--pepper-file=pepper", "--tls-cert=cert", "--tls-key=key"}
	tests := []struct {
		name  string
		args  []string
		valid bool
	}{
		{"direct", base, true},
		{"originMissingRestrictions", append(append([]string{}, base...), "--origin-mtls", "--origin-client-ca=ca"), false},
		{"origin", append(append([]string{}, base...), "--origin-mtls", "--origin-client-ca=ca", "--mandatory-tunnel", "--allowed-tunnel-cidr=127.0.0.1/32"), true},
		{"originBlankCA", append(append([]string{}, base...), "--origin-mtls", "--origin-client-ca= \t\n", "--mandatory-tunnel", "--allowed-tunnel-cidr=127.0.0.1/32"), false},
		{"missingIdentity", []string{"--tls-cert=cert", "--tls-key=key", "--pepper-file=pepper"}, false},
		{"identityNormalization", append(append([]string{}, base...), "--controller-id= controller.example "), false},
		{"tunnelWithoutMTLS", append(append([]string{}, base...), "--mandatory-tunnel"), false},
		{"accounts", append(append([]string{}, base...), "--totp-key-file=k", "--public-origin=https://vpn.example.test"), true},
		{"totpKeyWithoutOrigin", append(append([]string{}, base...), "--totp-key-file=k"), false},
		{"originWithoutTOTPKey", append(append([]string{}, base...), "--public-origin=https://vpn.example.test"), false},
		{"plainHTTPOrigin", append(append([]string{}, base...), "--totp-key-file=k", "--public-origin=http://vpn.example.test"), false},
		{"metrics", append(append([]string{}, base...), "--metrics-listen=127.0.0.1:9464"), true},
		{"metricsEverywhere", append(append([]string{}, base...), "--metrics-listen=0.0.0.0:9464"), false},
		{"metricsPrivate", append(append([]string{}, base...), "--metrics-listen=10.0.0.5:9464"), false},
		{"metricsName", append(append([]string{}, base...), "--metrics-listen=localhost:9464"), false},
		{"unexpectedArgument", append(append([]string{}, base...), "unexpected"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateArgs(tt.args); (err == nil) != tt.valid {
				t.Fatalf("valid=%t err=%v", tt.valid, err)
			}
		})
	}
}

func FuzzServeConfiguration(f *testing.F) {
	f.Add("controller.example", "cert", "", false, false, uint8(4))
	f.Add("\x00", "cert", "", false, false, uint8(4))
	f.Add(strings.Repeat("a", controlproto.MaxControllerIDBytes), "cert", "", false, false, uint8(4))
	f.Add(strings.Repeat("a", controlproto.MaxControllerIDBytes+1), "cert", "", false, false, uint8(4))
	f.Add("controller.example", "cert", "ca", true, true, uint8(4))
	f.Add("controller.example", "cert", " \t\n", true, true, uint8(4))
	f.Add("controller.example", " \t", "", false, false, uint8(0))
	f.Fuzz(func(t *testing.T, identity, required, ca string, origin, mandatory bool, field uint8) {
		if len(identity) > 4096 || len(required) > 4096 || len(ca) > 4096 {
			t.Skip()
		}
		args := []string{"--controller-id=" + identity, "--pepper-file=pepper", "--tls-cert=cert", "--tls-key=key"}
		identityErr := ValidateArgs(args)
		if (identityErr == nil) != (ValidateControllerIdentity(identity) == nil) {
			t.Fatal("command and direct identity validation disagree")
		}
		if len(identity) > controlproto.MaxControllerIDBytes && identityErr == nil {
			t.Fatal("oversized controller identity accepted")
		}
		fields := []string{"db", "listen", "controller-id", "pepper-file", "tls-cert", "tls-key"}
		args = append(args, "--"+fields[int(field)%len(fields)]+"="+required,
			fmt.Sprintf("--origin-mtls=%t", origin), fmt.Sprintf("--mandatory-tunnel=%t", mandatory), "--origin-client-ca="+ca)
		if origin {
			args = append(args, "--allowed-tunnel-cidr=127.0.0.1/32")
		}
		if ValidateArgs(args) != nil {
			return
		}
		// ADR-049/121, AB-10: accepted preflight must retain every required
		// value and cannot authorize a partial origin/tunnel configuration.
		if strings.TrimSpace(required) == "" {
			t.Fatal("blank required flag accepted")
		}
		if origin && (!mandatory || strings.TrimSpace(ca) == "") {
			t.Fatal("incomplete origin restrictions accepted")
		}
		if !origin && (mandatory || ca != "") {
			t.Fatal("tunnel configuration accepted without origin mTLS")
		}
	})
}

// AB-21: arbitrary flag syntax may fail only with sanitized categories or help.
func FuzzServeArguments(f *testing.F) {
	f.Add("")
	f.Add("--help")
	f.Add("--origin-mtls=invalid")
	f.Add("--controller-id=controller.test\x00--pepper-file=pepper\x00--tls-cert=cert\x00--tls-key=key")
	f.Add("--\x00unexpected")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			t.Skip()
		}
		args := strings.Split(input, "\x00")
		before := append([]string(nil), args...)
		err := ValidateArgs(args)
		if err != nil && !errors.Is(err, ErrConfiguration) && !errors.Is(err, flag.ErrHelp) {
			t.Fatal("flag parser exposed an unsanitized error")
		}
		if ValidateArgs(args) != err || !reflect.DeepEqual(args, before) {
			t.Fatal("argument validation changed its input or result")
		}
	})
}

// ADR-049/121, AB-10: accepted origin routes retain restrictions after canonicalization.
func FuzzServeOriginConfiguration(f *testing.F) {
	f.Add("127.0.0.1:8443", "127.0.0.1/32")
	f.Add("[::1]:8443", "::1/128")
	f.Add("10.0.0.1:8443", "10.0.0.3/24, ::1/128")
	f.Add("0.0.0.0:8443", "0.0.0.0/0")
	f.Add("controller.invalid:8443", "invalid")
	f.Fuzz(func(t *testing.T, listen, cidrs string) {
		if len(listen) > 256 || len(cidrs) > 4096 {
			t.Skip()
		}
		args := []string{"--controller-id=controller.test", "--pepper-file=pepper", "--tls-cert=cert", "--tls-key=key", "--origin-mtls", "--origin-client-ca=ca", "--mandatory-tunnel", "--listen=" + listen, "--allowed-tunnel-cidr=" + cidrs}
		if ValidateArgs(args) != nil {
			return
		}
		addr, err := netip.ParseAddrPort(listen)
		if err != nil || addr.Addr().IsUnspecified() || (!addr.Addr().IsPrivate() && !addr.Addr().IsLoopback()) {
			t.Fatal("unrestricted origin listener accepted")
		}
		var canonical []string
		for _, raw := range strings.Split(cidrs, ",") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil || prefix.Bits() <= 0 {
				t.Fatal("unrestricted tunnel prefix accepted")
			}
			canonical = append(canonical, prefix.Masked().String())
		}
		if err := ValidateArgs(append(args, "--listen="+addr.String(), "--allowed-tunnel-cidr="+strings.Join(canonical, ","))); err != nil {
			t.Fatal("canonical origin configuration rejected")
		}
		for _, restriction := range []string{"--origin-mtls=false", "--mandatory-tunnel=false", "--cloudflare-overwrites-ip", "--source-attribution=direct-tcp", "--allowed-tunnel-cidr=0.0.0.0/0"} {
			if ValidateArgs(append(args, restriction)) == nil {
				t.Fatal("origin security restriction could be weakened")
			}
		}
	})
}
