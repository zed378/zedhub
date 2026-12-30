package config

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParseAcceptsValidConfigurations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		want    []string
		metrics string
	}{
		{
			name: "metrics ipv4",
			in:   `{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:9100"}`,
			want: []string{"127.0.0.1:3478"}, metrics: "127.0.0.1:9100",
		},
		{
			name: "metrics ipv6",
			in:   `{"stunListen":["127.0.0.1:3478"],"metricsListen":"[::1]:9100"}`,
			want: []string{"127.0.0.1:3478"}, metrics: "[::1]:9100",
		},
		{
			name: "single ipv4",
			in:   `{"stunListen":["127.0.0.1:3478"]}`,
			want: []string{"127.0.0.1:3478"},
		},
		{
			name: "single ipv6",
			in:   `{"stunListen":["[::1]:3478"]}`,
			want: []string{"[::1]:3478"},
		},
		{
			name: "dual stack wildcard",
			in:   `{"stunListen":["0.0.0.0:1","[::]:65535"]}`,
			want: []string{"0.0.0.0:1", "[::]:65535"},
		},
		{
			name: "ipv6 then ipv4",
			in:   `{"stunListen":["[2001:db8::1]:3478","192.0.2.1:3478"]}`,
			want: []string{"[2001:db8::1]:3478", "192.0.2.1:3478"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.in))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if len(cfg.STUNListen) != len(tc.want) {
				t.Fatalf("len(STUNListen) = %d, want %d", len(cfg.STUNListen), len(tc.want))
			}
			var wantMetrics netip.AddrPort
			if tc.metrics != "" {
				wantMetrics = netip.MustParseAddrPort(tc.metrics)
			}
			if cfg.MetricsListen != wantMetrics {
				t.Fatal("incorrect metrics listener")
			}
			for i, w := range tc.want {
				if got := cfg.STUNListen[i].String(); got != w {
					t.Errorf("STUNListen[%d] = %q, want %q", i, got, w)
				}
			}
		})
	}
}

func TestParseSizeBoundary(t *testing.T) {
	base := `{"stunListen":["0.0.0.0:3478"]}`
	atLimit := base + strings.Repeat(" ", MaxConfigBytes-len(base))
	if _, err := Parse([]byte(atLimit)); err != nil {
		t.Fatalf("Parse() rejected config at exact %d-byte limit: %v", MaxConfigBytes, err)
	}
	if cfg, err := Parse([]byte(atLimit + " ")); !errors.Is(err, ErrInvalidConfig) || cfg != nil {
		t.Fatalf("Parse() accepted oversized config: cfg=%v err=%v", cfg, err)
	}
}

func TestParseRejectsInvalidConfigurations(t *testing.T) {
	canary := "synth" + "-" + "cfg" + "-" + "canary" + "-7a1c"
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"metrics null", `{"stunListen":["127.0.0.1:3478"],"metricsListen":null}`},
		{"metrics number", `{"stunListen":["127.0.0.1:3478"],"metricsListen":9100}`},
		{"metrics boolean", `{"stunListen":["127.0.0.1:3478"],"metricsListen":false}`},
		{"metrics array", `{"stunListen":["127.0.0.1:3478"],"metricsListen":[]}`},
		{"metrics object", `{"stunListen":["127.0.0.1:3478"],"metricsListen":{}}`},
		{"metrics empty", `{"stunListen":["127.0.0.1:3478"],"metricsListen":""}`},
		{"metrics public", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"203.0.113.1:9100"}`},
		{"metrics private", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"10.0.0.1:9100"}`},
		{"metrics wildcard", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"0.0.0.0:9100"}`},
		{"metrics wildcard ipv6", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"[::]:9100"}`},
		{"metrics zone", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"[::1%lo]:9100"}`},
		{"metrics hostname", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"localhost:9100"}`},
		{"metrics zero port", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:0"}`},
		{"metrics overflow", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:65536"}`},
		{"metrics canary", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"` + canary + `"}`},
		{"metrics duplicate", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:9100","metricsListen":"127.0.0.1:9101"}`},
		{"metrics folded duplicate", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:9100","METRICSLISTEN":"127.0.0.1:9101"}`},
		{"metrics escaped duplicate", `{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:9100","metrics\u004cisten":"127.0.0.1:9101"}`},
		{"metrics key case", `{"stunListen":["127.0.0.1:3478"],"MetricsListen":"127.0.0.1:9100"}`},
		{"null root", "null"},
		{"array root", "[]"},
		{"empty object", "{}"},
		{"trailing value", `{"stunListen":["127.0.0.1:3478"]}{}`},
		{"invalid utf8", "{\"stunListen\":[\"127.0.0.1:3478\"],\"x\":\"\xff\"}"},
		{"unknown key", `{"stunListen":["127.0.0.1:3478"],"extra":"` + canary + `"}`},
		{"wrong key case", `{"STUNListen":["127.0.0.1:3478"]}`},
		{"duplicate key", `{"stunListen":["127.0.0.1:3478"],"stunListen":["` + canary + `"]}`},
		{"case-folded duplicate key", `{"stunListen":["127.0.0.1:3478"],"STUNLISTEN":["` + canary + `"]}`},
		{"escaped duplicate key", `{"stunListen":["127.0.0.1:3478"],"stun\u004cisten":["127.0.0.1:3478"]}`},
		{"unpaired surrogate in key", `{"stunListen":["127.0.0.1:3478"],"\ud800":1}`},
		{"unpaired surrogate in value", `{"stunListen":["` + `\ud800` + `"]}`},
		{"null stunListen", `{"stunListen":null}`},
		{"string stunListen", `{"stunListen":"127.0.0.1:3478"}`},
		{"empty stunListen", `{"stunListen":[]}`},
		{"null element", `{"stunListen":[null]}`},
		{"number element", `{"stunListen":[3478]}`},
		{"three addresses", `{"stunListen":["127.0.0.1:3478","[::1]:3478","192.0.2.1:3478"]}`},
		{"duplicate ipv4 family", `{"stunListen":["127.0.0.1:3478","192.0.2.1:3478"]}`},
		{"duplicate ipv6 family", `{"stunListen":["[::1]:3478","[2001:db8::1]:3478"]}`},
		{"ipv4-mapped ipv6", `{"stunListen":["[::ffff:192.0.2.1]:3478"]}`},
		{"ipv4-mapped ipv6 with ipv4", `{"stunListen":["127.0.0.1:3478","[::ffff:127.0.0.1]:3478"]}`},
		{"ipv6 zone", `{"stunListen":["[fe80::1%eth0]:3478"]}`},
		{"port zero ipv4", `{"stunListen":["0.0.0.0:0"]}`},
		{"port zero ipv6", `{"stunListen":["[::]:0"]}`},
		{"port overflow", `{"stunListen":["127.0.0.1:65536"]}`},
		{"hostname", `{"stunListen":["relay.example:3478"]}`},
		{"missing port", `{"stunListen":["127.0.0.1"]}`},
		{"multicast ipv4", `{"stunListen":["224.0.0.1:3478"]}`},
		{"multicast ipv6", `{"stunListen":["[ff02::1]:3478"]}`},
		{"broadcast ipv4", `{"stunListen":["255.255.255.255:3478"]}`},
		{"whitespace in addr", `{"stunListen":[" 127.0.0.1:3478"]}`},
		{"secret in invalid addr", `{"stunListen":["` + canary + `:3478"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.in))
			if err != ErrInvalidConfig || cfg != nil {
				t.Fatalf("Parse(%s) = cfg=%v err=%v, want nil, ErrInvalidConfig", tc.name, cfg, err)
			}
			// AB-21: error text must never reflect input values.
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("error leaked canary: %v", err)
			}
		})
	}
}

func FuzzRelayConfig(f *testing.F) {
	f.Add([]byte(`{"stunListen":["0.0.0.0:3478"]}`))
	f.Add([]byte(`{"stunListen":["0.0.0.0:3478","[::]:3478"]}`))
	f.Add([]byte(`{"stunListen":["[::ffff:192.0.2.1]:3478"]}`))
	f.Add([]byte(`{"stunListen":["[fe80::1%eth0]:3478"]}`))
	f.Add([]byte(`{"stunListen":["127.0.0.1:0"]}`))
	f.Add([]byte(`{"stunListen":["127.0.0.1:3478"],"STUNLISTEN":["127.0.0.1:3479"]}`))
	f.Add([]byte(`{"stunListen":["\ud800"]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:9100"}`))
	f.Add([]byte(`{"stunListen":["127.0.0.1:3478"],"metricsListen":"[::1]:9100"}`))
	f.Add([]byte(`{"stunListen":["127.0.0.1:3478"],"metricsListen":"0.0.0.0:9100"}`))
	f.Add([]byte(`{"stunListen":["127.0.0.1:3478"],"metricsListen":null}`))
	f.Add([]byte(`{"stunListen":["127.0.0.1:3478"],"metricsListen":"127.0.0.1:9100","METRICSLISTEN":"127.0.0.1:9101"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			if cfg != nil || err != ErrInvalidConfig {
				t.Fatalf("invalid config returned cfg=%v err=%v", cfg, err)
			}
			return
		}
		if cfg == nil || len(data) == 0 || len(data) > MaxConfigBytes {
			t.Fatal("accepted config violates size bounds")
		}
		if ap := cfg.MetricsListen; ap != (netip.AddrPort{}) && (!ap.Addr().IsLoopback() || ap.Addr().Zone() != "" || ap.Port() == 0) {
			t.Fatal("accepted unsafe metrics listener")
		}
		if len(cfg.STUNListen) < 1 || len(cfg.STUNListen) > 2 {
			t.Fatalf("accepted %d listen addresses", len(cfg.STUNListen))
		}
		var hasV4, hasV6 bool
		for _, ap := range cfg.STUNListen {
			a := ap.Addr()
			if !ap.IsValid() || ap.Port() == 0 || a.Is4In6() || a.Zone() != "" || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				t.Fatalf("accepted invalid listen address %v", ap)
			}
			if a.Is4() {
				if hasV4 {
					t.Fatal("accepted duplicate IPv4 listen address")
				}
				hasV4 = true
			} else if a.Is6() {
				if hasV6 {
					t.Fatal("accepted duplicate IPv6 listen address")
				}
				hasV6 = true
			} else {
				t.Fatalf("accepted address of unknown family: %v", ap)
			}
		}
		// Ensure Parse accepts its own canonical output shape.
		strs := make([]string, len(cfg.STUNListen))
		for i, ap := range cfg.STUNListen {
			strs[i] = ap.String()
		}
		var metricsListen string
		if cfg.MetricsListen.IsValid() {
			metricsListen = cfg.MetricsListen.String()
		}
		reencoded, err := json.Marshal(struct {
			STUNListen    []string `json:"stunListen"`
			MetricsListen string   `json:"metricsListen,omitempty"`
		}{STUNListen: strs, MetricsListen: metricsListen})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(reencoded); err != nil {
			t.Fatalf("round-trip Parse(%s) failed: %v", reencoded, err)
		}
	})
}

func TestParseFeedConfigurations(t *testing.T) {
	const (
		validRelayID = "55555555-5555-4555-8555-555555555555"
		validCtrlID  = "controller.test"
		validCtrlURL = "https://controller.test:8443"
		validCAFile  = "/etc/zedhub/ca.pem"
		validIDDir   = "/var/lib/zedhub/relay"
	)
	canary := "synth" + "-" + "feed" + "-" + "canary" + "-9f2a"

	t.Run("stun only keeps feed nil", func(t *testing.T) {
		cfg, err := Parse([]byte(`{"stunListen":["127.0.0.1:3478"]}`))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Feed != nil {
			t.Fatalf("expected nil Feed, got %+v", cfg.Feed)
		}
	})

	t.Run("identityDir alone keeps feed nil", func(t *testing.T) {
		cfg, err := Parse([]byte(`{"stunListen":["127.0.0.1:3478"],"identityDir":"` + validIDDir + `"}`))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Feed != nil || cfg.IdentityDir != validIDDir {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("feed without caFile", func(t *testing.T) {
		in := `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`
		cfg, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Feed == nil {
			t.Fatal("expected non-nil Feed")
		}
		if cfg.Feed.RelayID != validRelayID || cfg.Feed.ControllerID != validCtrlID || cfg.Feed.ControllerURL != validCtrlURL || cfg.Feed.CAFile != "" || cfg.IdentityDir != validIDDir {
			t.Fatalf("unexpected Feed: %+v", cfg.Feed)
		}
		// Optional caFile omitted -> RootCAs returns (nil, nil).
		if pool, err := cfg.Feed.RootCAs(); err != nil || pool != nil {
			t.Fatalf("RootCAs() = (%v, %v), want (nil, nil)", pool, err)
		}
	})

	t.Run("feed with caFile", func(t *testing.T) {
		in := `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","caFile":"` + validCAFile + `","identityDir":"` + validIDDir + `"}`
		cfg, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Feed == nil || cfg.Feed.CAFile != validCAFile {
			t.Fatalf("unexpected Feed: %+v", cfg.Feed)
		}
		// Unloaded config with caFile configured must fail closed instead of falling back to system roots.
		if pool, err := cfg.Feed.RootCAs(); !errors.Is(err, ErrInvalidConfig) || pool != nil {
			t.Fatalf("unloaded RootCAs() with caFile = (%v, %v), want (nil, ErrInvalidConfig)", pool, err)
		}
	})

	t.Run("feed size boundary 4 KiB", func(t *testing.T) {
		base := `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","caFile":"` + validCAFile + `","identityDir":"` + validIDDir + `"}`
		atLimit := base + strings.Repeat(" ", MaxConfigBytes-len(base))
		if _, err := Parse([]byte(atLimit)); err != nil {
			t.Fatalf("rejected feed config at %d bytes: %v", MaxConfigBytes, err)
		}
		if _, err := Parse([]byte(atLimit + " ")); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("accepted oversized feed config: %v", err)
		}
	})

	invalid := []struct {
		name string
		in   string
	}{
		{"only relayId", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `"}`},
		{"identityDir with caFile only", `{"stunListen":["127.0.0.1:3478"],"caFile":"` + validCAFile + `","identityDir":"` + validIDDir + `"}`},
		{"identityDir with relayId only", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","identityDir":"` + validIDDir + `"}`},
		{"relative identityDir alone", `{"stunListen":["127.0.0.1:3478"],"identityDir":"relay"}`},
		{"only caFile", `{"stunListen":["127.0.0.1:3478"],"caFile":"` + validCAFile + `"}`},
		{"missing identityDir", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `"}`},
		{"missing controllerUrl", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","identityDir":"` + validIDDir + `"}`},
		{"missing controllerId", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"missing relayId", `{"stunListen":["127.0.0.1:3478"],"controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"uppercase relayId", `{"stunListen":["127.0.0.1:3478"],"relayId":"55555555-5555-4555-8555-55555555555A","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"non-uuid relayId", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + canary + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"empty controllerId", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"http controllerUrl", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"http://controller.test:8080","identityDir":"` + validIDDir + `"}`},
		{"controllerUrl with path", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"https://controller.test/path","identityDir":"` + validIDDir + `"}`},
		{"controllerUrl with userinfo", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"https://u:` + canary + `@controller.test","identityDir":"` + validIDDir + `"}`},
		{"controllerUrl with query", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"https://controller.test?a=1","identityDir":"` + validIDDir + `"}`},
		{"relative caFile", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","caFile":"ca.pem","identityDir":"` + validIDDir + `"}`},
		{"empty caFile", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","caFile":"","identityDir":"` + validIDDir + `"}`},
		{"null caFile", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","caFile":null,"identityDir":"` + validIDDir + `"}`},
		{"caFile dotdot", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","caFile":"/etc/../tmp/ca.pem","identityDir":"` + validIDDir + `"}`},
		{"relative identityDir", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"relay"}`},
		{"root identityDir", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"/"}`},
		{"dotdot identityDir", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"/var/lib/../tmp/relay"}`},
		{"case variant relayID", `{"stunListen":["127.0.0.1:3478"],"relayID":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"case variant controllerURL", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerURL":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"duplicate feed key", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
		{"case-folded duplicate feed key", `{"stunListen":["127.0.0.1:3478"],"relayId":"` + validRelayID + `","RELAYID":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"}`},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.in))
			if !errors.Is(err, ErrInvalidConfig) || cfg != nil {
				t.Fatalf("Parse(%s) = (%v, %v), want (nil, ErrInvalidConfig)", tc.name, cfg, err)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("AB-21 error leaked canary: %v", err)
			}
		})
	}
}

func TestParseRelayConfigurations(t *testing.T) {
	const (
		validRelayID  = "55555555-5555-4555-8555-555555555555"
		validCtrlID   = "controller.test"
		validCtrlURL  = "https://controller.test:8443"
		validIDDir    = "/var/lib/zedhub/relay"
		validCertFile = "/etc/zedhub/relay/tls.crt"
		validKeyFile  = "/etc/zedhub/relay/tls.key"
		feedFields    = `"relayId":"` + validRelayID + `","controllerId":"` + validCtrlID + `","controllerUrl":"` + validCtrlURL + `","identityDir":"` + validIDDir + `"`
	)
	canary := "synth" + "-" + "relay" + "-" + "canary" + "-4c8d"

	t.Run("stun only keeps relay nil", func(t *testing.T) {
		cfg, err := Parse([]byte(`{"stunListen":["127.0.0.1:3478"]}`))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Relay != nil {
			t.Fatalf("expected nil Relay, got %+v", cfg.Relay)
		}
	})

	t.Run("feed only keeps relay nil", func(t *testing.T) {
		in := `{"stunListen":["127.0.0.1:3478"],` + feedFields + `}`
		cfg, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Relay != nil {
			t.Fatalf("expected nil Relay, got %+v", cfg.Relay)
		}
	})

	t.Run("valid dual stack relay with feed", func(t *testing.T) {
		in := `{"stunListen":["0.0.0.0:3478","[::]:3478"],` + feedFields + `,"relay":{"listen":["0.0.0.0:443","[::]:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`
		cfg, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Relay == nil {
			t.Fatal("expected non-nil Relay")
		}
		if len(cfg.Relay.Listen) != 2 || cfg.Relay.Listen[0].String() != "0.0.0.0:443" || cfg.Relay.Listen[1].String() != "[::]:443" {
			t.Fatalf("unexpected Relay.Listen: %v", cfg.Relay.Listen)
		}
		if cfg.Relay.TLSCertFile != validCertFile || cfg.Relay.TLSKeyFile != validKeyFile {
			t.Fatalf("unexpected Relay cert/key paths: %+v", cfg.Relay)
		}
		if DefaultRelayPort != 443 {
			t.Fatalf("DefaultRelayPort = %d, want 443", DefaultRelayPort)
		}
	})

	t.Run("relay size boundary 4 KiB", func(t *testing.T) {
		base := `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`
		atLimit := base + strings.Repeat(" ", MaxConfigBytes-len(base))
		if _, err := Parse([]byte(atLimit)); err != nil {
			t.Fatalf("rejected relay config at %d bytes: %v", MaxConfigBytes, err)
		}
		if _, err := Parse([]byte(atLimit + " ")); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("accepted oversized relay config: %v", err)
		}
	})

	validRelay := `"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}`
	invalid := []struct {
		name string
		in   string
	}{
		// ADR-168: no UDP 3479 relay listener configuration is accepted.
		{"udp3479 udpListen key", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,` + validRelay + `,"udpListen":["127.0.0.1:3479"]}`},
		{"udp3479 relayUdpListen key", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relayUdpListen":["127.0.0.1:3479"]}`},
		{"udp3479 nested udpListen key", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"udpListen":["127.0.0.1:3479"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"udp3479 relayUdp key", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relayUdp":["127.0.0.1:3479"]}`},
		// Forwarding requires feed settings (ADR-166).
		{"relay without feed", `{"stunListen":["127.0.0.1:3478"],` + validRelay + `}`},
		{"relay with identityDir only", `{"stunListen":["127.0.0.1:3478"],"identityDir":"` + validIDDir + `",` + validRelay + `}`},
		// Strictness inside relay object.
		{"null relay", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":null}`},
		{"array relay", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":[]}`},
		{"empty relay", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{}}`},
		{"missing listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"missing tlsCertFile", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsKeyFile":"` + validKeyFile + `"}}`},
		{"missing tlsKeyFile", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `"}}`},
		{"unknown key inside relay", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `","maxConns":10}}`},
		{"duplicate key inside relay", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"listen":["127.0.0.1:444"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"case-folded duplicate inside relay", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"LISTEN":["127.0.0.1:444"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"wrong key case tlsCertfile", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertfile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"duplicate relay object", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,` + validRelay + `,` + validRelay + `}`},
		{"case-folded duplicate relay object", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,` + validRelay + `,"RELAY":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		// Path validation.
		{"relative cert file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"tls.crt","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"relative key file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"tls.key"}}`},
		{"dotdot cert file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"/etc/../tmp/tls.crt","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"dotdot key file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"/etc/../tmp/tls.key"}}`},
		{"empty cert file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"null key file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":null}}`},
		{"root cert file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"/","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"same cert and key file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validCertFile + `"}}`},
		{"cleaned same cert and key file", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"/etc/zedhub/relay/tls.pem","tlsKeyFile":"/etc/zedhub//relay/tls.pem"}}`},
		// Listen address validation.
		{"empty listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":[],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"three listen addrs", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443","[::1]:443","192.0.2.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"duplicate ipv4 listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443","192.0.2.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"4in6 listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["[::ffff:192.0.2.1]:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"zoned ipv6 listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["[fe80::1%eth0]:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"multicast listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["224.0.0.1:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"broadcast listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["255.255.255.255:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"port zero listen", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:0"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"hostname listen with canary", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["` + canary + `:443"],"tlsCertFile":"` + validCertFile + `","tlsKeyFile":"` + validKeyFile + `"}}`},
		{"canary in cert path", `{"stunListen":["127.0.0.1:3478"],` + feedFields + `,"relay":{"listen":["127.0.0.1:443"],"tlsCertFile":"rel/` + canary + `","tlsKeyFile":"` + validKeyFile + `"}}`},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.in))
			if !errors.Is(err, ErrInvalidConfig) || cfg != nil {
				t.Fatalf("Parse(%s) = (%v, %v), want (nil, ErrInvalidConfig)", tc.name, cfg, err)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("AB-21 error leaked canary: %v", err)
			}
		})
	}
}
