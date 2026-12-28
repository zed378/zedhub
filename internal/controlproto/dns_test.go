package controlproto

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/zed378/zedhub/internal/dnsconf"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func validDNSConfig() *controlv1.DnsConfig {
	return &controlv1.DnsConfig{
		BaseDomain:      "zedhub.internal",
		NetworkName:     "office",
		OverlayPrefixes: []string{"100.64.0.0/16", "fd12:3456:789a::/48"},
		SplitRoutes: []*controlv1.SplitDnsRoute{
			{Domain: "a.corp.example", Servers: []string{"10.0.0.2:53", "10.0.0.1:53"}},
			{Domain: "corp.example", Servers: []string{"[fd00::1]:5353"}},
		},
	}
}

func dnsSnapshot(minor uint32) *controlv1.NetmapEnvelope {
	env := validStrictSnapshot(minor, nil)
	s := env.GetSnapshot()
	s.Self.NodeName, s.Peers[0].NodeName, s.DnsConfig = "web", "db", validDNSConfig()
	return env
}

func dnsDelta(minor uint32) *controlv1.NetmapEnvelope {
	env := validDelta(minor, nil)
	env.GetDelta().DnsConfigUpdate = validDNSConfig()
	return env
}

// AB-10: an older stream never carries a DNS field, in memory or on the wire.
func TestDNSFieldsNeedProtocol14(t *testing.T) {
	for name, env := range map[string]func(uint32) *controlv1.NetmapEnvelope{"snapshot": dnsSnapshot, "delta": dnsDelta} {
		for minor := range uint32(DNSMinor + 1) {
			e := env(minor)
			raw, err := proto.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			_, decodeErr := DecodeNetmapEnvelopeForVersion(raw, minor)
			validErr := ValidateNetmapEnvelopeForVersion(e, minor)
			if ok := minor >= DNSMinor; (validErr == nil) != ok || (decodeErr == nil) != ok {
				t.Errorf("%s on 1.%d: validate %v, decode %v", name, minor, validErr, decodeErr)
			}
		}
	}
	for name, set := range map[string]func(*controlv1.NetmapSnapshot){
		"self name": func(s *controlv1.NetmapSnapshot) { s.Self.NodeName = "web" },
		"peer name": func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodeName = "web" },
	} {
		env := validStrictSnapshot(3, nil)
		set(env.GetSnapshot())
		if err := ValidateNetmapEnvelopeForVersion(env, 3); !errors.Is(err, ErrMalformedMessage) {
			t.Errorf("%s on 1.3: %v", name, err)
		}
	}
}

func TestDNSFieldValidation(t *testing.T) {
	many := func(n int) []*controlv1.SplitDnsRoute {
		out := make([]*controlv1.SplitDnsRoute, n)
		for i := range out {
			out[i] = &controlv1.SplitDnsRoute{Domain: fmt.Sprintf("r%02d.example", i), Servers: []string{"10.0.0.1:53"}}
		}
		return out
	}
	for name, tc := range map[string]struct {
		change func(*controlv1.NetmapSnapshot)
		ok     bool
	}{
		"complete":          {func(*controlv1.NetmapSnapshot) {}, true},
		"no names":          {func(s *controlv1.NetmapSnapshot) { s.Self.NodeName, s.Peers[0].NodeName = "", "" }, true},
		"names without DNS": {func(s *controlv1.NetmapSnapshot) { s.DnsConfig = nil }, true},
		"no routes":         {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.SplitRoutes = nil }, true},
		"32 routes":         {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.SplitRoutes = many(32) }, true},
		"33 routes":         {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.SplitRoutes = many(33) }, false},
		"empty config":      {func(s *controlv1.NetmapSnapshot) { s.DnsConfig = &controlv1.DnsConfig{} }, false},
		"same name twice":   {func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodeName = "web" }, false},
		"upper-case name":   {func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodeName = "Db" }, false},
		"name with a dot":   {func(s *controlv1.NetmapSnapshot) { s.Self.NodeName = "a.b" }, false},
		"network name":      {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.NetworkName = "my_net" }, false},
		"base domain":       {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.BaseDomain = "internal" }, false},
		"one prefix":        {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.OverlayPrefixes = s.DnsConfig.OverlayPrefixes[:1] }, false},
		"wide prefix":       {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.OverlayPrefixes[0] = "0.0.0.0/0" }, false},
		"wide IPv6 prefix":  {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.OverlayPrefixes[1] = "fc00::/7" }, false},
		"host bits":         {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.OverlayPrefixes[0] = "100.64.0.1/16" }, false},
		"order": {func(s *controlv1.NetmapSnapshot) {
			r := s.DnsConfig.SplitRoutes
			r[0], r[1] = r[1], r[0]
		}, false},
		"route takes the base": {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.SplitRoutes[1].Domain = "zedhub.internal" }, false},
		"server without port":  {func(s *controlv1.NetmapSnapshot) { s.DnsConfig.SplitRoutes[0].Servers[0] = "10.0.0.2" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			env := dnsSnapshot(DNSMinor)
			tc.change(env.GetSnapshot())
			if err := ValidateStrictP1NetmapEnvelopeForVersion(env, DNSMinor); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok = %t", err, tc.ok)
			}
		})
	}
	off := dnsDelta(DNSMinor)
	off.GetDelta().DnsConfigUpdate = &controlv1.DnsConfig{}
	if err := ValidateStrictP1NetmapEnvelopeForVersion(off, DNSMinor); err != nil {
		t.Fatalf("delta that turns DNS off: %v", err)
	}
	off.GetDelta().DnsConfigUpdate = &controlv1.DnsConfig{NetworkName: "office"}
	if err := ValidateStrictP1NetmapEnvelopeForVersion(off, DNSMinor); err == nil {
		t.Fatal("accepted a delta with half a configuration")
	}
}

// AB-04: counts and sizes are refused before the message is decoded.
func TestAB04_DNSConfigBoundsBeforeDecode(t *testing.T) {
	route := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte("a.example"))
	for name, tc := range map[string]struct {
		field protowire.Number
		value []byte
		n     int
		ok    bool
	}{
		"32 routes":     {4, route, dnsconf.MaxSplitRoutes, true},
		"33 routes":     {4, route, dnsconf.MaxSplitRoutes + 1, false},
		"3 prefixes":    {3, []byte("100.64.0.0/16"), 3, false},
		"long base":     {1, bytes.Repeat([]byte("a"), dnsconf.MaxBaseDomainBytes+1), 1, false},
		"long label":    {2, bytes.Repeat([]byte("a"), dnsconf.MaxLabelBytes+1), 1, false},
		"unknown field": {9, []byte("x"), 1, false},
	} {
		var raw []byte
		for range tc.n {
			raw = protowire.AppendBytes(protowire.AppendTag(raw, tc.field, protowire.BytesType), tc.value)
		}
		if err := prescanMessageForVersion(raw, kindDnsConfig, false, DNSMinor); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
