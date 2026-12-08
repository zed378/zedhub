package serve

import (
	"errors"
	"flag"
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
		{"missingIdentity", []string{"--tls-cert=cert", "--tls-key=key", "--pepper-file=pepper"}, false},
		{"identityNormalization", append(append([]string{}, base...), "--controller-id= controller.example "), false},
		{"tunnelWithoutMTLS", append(append([]string{}, base...), "--mandatory-tunnel"), false},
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
	f.Add("controller.example")
	f.Add("\x00")
	f.Add(strings.Repeat("a", controlproto.MaxControllerIDBytes))
	f.Add(strings.Repeat("a", controlproto.MaxControllerIDBytes+1))
	f.Fuzz(func(t *testing.T, identity string) {
		if len(identity) > 4096 {
			t.Skip()
		}
		err := ValidateArgs([]string{"--controller-id=" + identity, "--pepper-file=pepper", "--tls-cert=cert", "--tls-key=key"})
		if (err == nil) != (ValidateControllerIdentity(identity) == nil) {
			t.Fatal("command and direct identity validation disagree")
		}
		if len(identity) > controlproto.MaxControllerIDBytes && err == nil {
			t.Fatal("oversized controller identity accepted")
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
