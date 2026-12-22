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
		name string
		in   string
		want []string
	}{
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
		reencoded, err := json.Marshal(struct {
			STUNListen []string `json:"stunListen"`
		}{STUNListen: strs})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(reencoded); err != nil {
			t.Fatalf("round-trip Parse(%s) failed: %v", reencoded, err)
		}
	})
}
