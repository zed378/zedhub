package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relay/config"
)

// AB-21: never open a path supplied by the fuzzer.
func FuzzRelayArguments(f *testing.F) {
	for _, seed := range []string{"", "--version", "--help", "-h=false", "--version=invalid", "--\x00positional", "--version\x00--help"} {
		f.Add(seed)
	}
	f.Add("--config=synthetic")
	f.Add("--config=synthetic\x00--help")
	f.Add("--config=synthetic\x00--print-identity")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			t.Skip()
		}
		args := strings.Split(input, "\x00")
		if input == "" {
			args = nil
		}
		parse := func(out, diagnostic *bytes.Buffer) int {
			loaded := false
			code := runWithAllDeps(context.Background(), args, out, diagnostic, relayDeps{
				loadCfg: func(string) (*config.Config, error) {
					cfg := feedTestConfig(netip.AddrPort{})
					cfg.Relay = &config.RelayConfig{}
					return cfg, nil
				},
				loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
				loadCert: func(string, string) (tls.Certificate, error) {
					loaded = true
					return tls.Certificate{}, errors.New(input)
				},
			})
			if loaded || code == 1 {
				stamp, fields, _ := strings.Cut(diagnostic.String(), " ")
				_, err := time.Parse(time.RFC3339Nano, strings.TrimPrefix(stamp, "time="))
				if err != nil || !loaded || code != 1 || out.Len() != 0 || fields != "level=ERROR msg=\"relay event\" component=zedhub-relay event=relay_listen outcome=failure reason=tls\n" {
					t.Fatal("unexpected TLS refusal")
				}
				diagnostic.Reset()
				diagnostic.WriteString(fields)
			}
			return code
		}
		var out, diagnostic bytes.Buffer
		code := parse(&out, &diagnostic)
		if code != 0 && code != 2 && code != 1 {
			t.Fatal("unexpected exit code with working output writers")
		}
		if code == 2 {
			if out.Len() != 0 || (diagnostic.String() != "zedhub-relay: invalid arguments\n" && diagnostic.String() != "zedhub-relay: unexpected positional arguments\n") {
				t.Fatal("argument failure exposed untrusted input")
			}
		} else if code == 0 && out.String() == (&fakeIdentity{}).PublicKeyBase64()+"\n" {
			if diagnostic.Len() != 0 || !strings.Contains(input, "-print-identity") {
				t.Fatal("unexpected identity output")
			}
		} else if code == 0 && (diagnostic.Len() != 0 || (!strings.HasPrefix(out.String(), "Usage: zedhub-relay") && out.String() != "zedhub-relay "+version+"\n")) {
			t.Fatal("successful arguments returned unexpected output")
		}
		var againOut, againDiagnostic bytes.Buffer
		if parse(&againOut, &againDiagnostic) != code || againOut.String() != out.String() || againDiagnostic.String() != diagnostic.String() {
			t.Fatal("relay argument parsing is not repeatable")
		}
	})
}
