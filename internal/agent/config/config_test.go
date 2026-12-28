package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

func TestParseAcceptsDocumentedFieldsAndDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":"/etc/zedhub/relay-ca.pem","proxyFile":"/etc/zedhub/proxy.json","stateDir":"/var/lib/zedhub/agent","operatorGroup":"zedhub","listenPort":65535}`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.ControllerURL != "https://controller.example" || cfg.CAFile != "/etc/zedhub/ca.pem" || cfg.RelayCAFile != "/etc/zedhub/relay-ca.pem" || cfg.ProxyFile != "/etc/zedhub/proxy.json" || cfg.StateDir != "/var/lib/zedhub/agent" || cfg.OperatorGroup != "zedhub" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	if cfg.ControllerID != "controller.example" || cfg.ListenPort != 65535 {
		t.Fatal("ADR-097 fields were not preserved")
	}
	if pool, err := cfg.RelayRootCAs(); err != ErrInvalidConfig || pool != nil {
		t.Fatalf("unloaded config with relayCAFile must fail closed, got pool=%v err=%v", pool, err)
	}
	cfg, err = Parse([]byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem"}`))
	if err != nil {
		t.Fatalf("Parse() with defaults error = %v", err)
	}
	if cfg.StateDir != DefaultStateDir || cfg.RelayCAFile != "" || cfg.ProxyFile != "" || cfg.OperatorGroup != "" || cfg.ListenPort != 51820 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if pool, err := cfg.RelayRootCAs(); err != nil || pool != nil {
		t.Fatalf("omitted relayCAFile must return nil pool for OS roots, got pool=%v err=%v", pool, err)
	}

	omitted := Config{ControllerID: "controller.example", CAFile: "/etc/zedhub/ca.pem", ListenPort: DefaultListenPort}
	rawOmitted, err := json.Marshal(omitted)
	if err != nil {
		t.Fatalf("json.Marshal(omitted) error = %v", err)
	}
	parsedOmitted, err := Parse(rawOmitted)
	if err != nil || parsedOmitted.ControllerURL != "" {
		t.Fatalf("Parse(marshaled omitted controllerURL) = %+v, err = %v", parsedOmitted, err)
	}
}

func TestAB04_ADR097StrictFields(t *testing.T) {
	base := `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem"`
	for _, field := range []string{
		`"listenPort":0`, `"listenPort":-1`, `"listenPort":65536`,
		`"listenPort":1.5`, `"listenPort":1e3`, `"listenPort":"51820"`,
		`"listenPort":null`, `"listenPort":true`, `"listenPort":{}`,
		`"listenPort":1,"listenPort":2`, `"ListenPort":51820`,
		`"controllerID":"duplicate"`, `"controller\u0049D":"duplicate"`,
		`"networkID":"not-configurable"`, `"nodeID":"not-configurable"`,
	} {
		if cfg, err := Parse([]byte(base + "," + field + "}")); err == nil || cfg != nil {
			t.Fatalf("accepted invalid field %s", field)
		}
	}
	for _, id := range []string{"", "bad\nidentity", strings.Repeat("x", controlproto.MaxControllerIDBytes+1)} {
		encoded, err := json.Marshal(id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse([]byte(`{"controllerURL":"https://controller.example","caFile":"/ca","controllerID":` + string(encoded) + `}`)); err == nil {
			t.Fatal("accepted invalid controller identity")
		}
	}
	for _, id := range []string{"null", "123", "[]", "{}"} {
		if _, err := Parse([]byte(`{"controllerURL":"https://controller.example","caFile":"/ca","controllerID":` + id + `}`)); err == nil {
			t.Fatal("accepted non-string controller identity")
		}
	}
	if _, err := Parse([]byte(`{"controllerURL":"https://controller.example","caFile":"/ca"}`)); err == nil {
		t.Fatal("accepted missing controller identity")
	}
}

func TestADR097IdentityBytesAndSizeBoundary(t *testing.T) {
	input := `{"controllerURL":"https://controller.example","controllerID":" Ctrl-é ","caFile":"/ca","listenPort":1}`
	cfg, err := Parse([]byte(input))
	if err != nil || cfg.ControllerID != " Ctrl-é " || cfg.ListenPort != 1 {
		t.Fatal("controller identity bytes or minimum port were not preserved")
	}
	padded := input + strings.Repeat(" ", maxConfigBytes-len(input))
	if _, err := Parse([]byte(padded)); err != nil {
		t.Fatal("rejected configuration at the size limit")
	}
	for _, data := range []string{padded + " ", input + `{}`, input + `null`, `null`, `[]`} {
		if cfg, err := Parse([]byte(data)); err == nil || cfg != nil {
			t.Fatal("accepted oversized or invalid JSON document")
		}
	}
}

func TestLoadProxyWithoutConfiguration(t *testing.T) {
	for _, cfg := range []*Config{nil, {}} {
		proxy, err := cfg.LoadProxy()
		if proxy != nil || err != nil {
			t.Fatal("unconfigured proxy must remain absent")
		}
	}
}

func TestParseRejectsUnknownDuplicateAndOversizedFields(t *testing.T) {
	for name, input := range map[string]string{
		"unknown":   `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","secret":"SYNTHETIC_SECRET_CONFIG"}`,
		"duplicate": `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","caFile":"SYNTHETIC_SECRET_CONFIG"}`,
		"oversized": `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","stateDir":"` + strings.Repeat("x", maxConfigBytes) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(input))
			if err == nil {
				t.Fatal("Parse() accepted invalid input")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_CONFIG") {
				t.Fatalf("error leaked input: %v", err)
			}
		})
	}
}

func TestParseRejectsInvalidControllerAndPaths(t *testing.T) {
	for _, input := range []string{
		`{"controllerURL":"http://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem"}`,
		`{"controllerURL":"https://controller.example/path","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"relative.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":"relative.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":""}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":null}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":123}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":"/etc/zedhub/a\n.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":"/etc/zedhub/\u0000.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":"/etc/zedhub/\ud800.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","relayCAFile":"/a.pem","relayCAFile":"/b.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","RelayCAFile":"/a.pem"}`,
		`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","operatorGroup":"bad/group"}`,
	} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Fatalf("Parse() accepted invalid input %s", input)
		}
	}
}

func TestParsePortMapping(t *testing.T) {
	const head = `{"controllerID":"controller.example","caFile":"/ca"`
	for tail, want := range map[string]bool{`}`: true, `,"portMapping":true}`: true, `,"portMapping":false}`: false} {
		cfg, err := Parse([]byte(head + tail))
		if err != nil || cfg.PortMapping != want {
			t.Fatalf("Parse(%s) = %v, want portMapping %v", tail, err, want)
		}
	}
	for _, tail := range []string{`null`, `0`, `"false"`, `[]`, `{}`, `false,"portMapping":true`} {
		if _, err := Parse([]byte(head + `,"portMapping":` + tail + `}`)); err == nil {
			t.Fatalf("accepted portMapping %s", tail)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"controllerID":"controller.example","caFile":"/ca","portMapping":false}`))
	f.Add([]byte(`{"controllerID":"controller.example","caFile":"/ca-\ud800.pem"}`))
	f.Add([]byte(`{"controllerID":"controller.example","caFile":"/ca-\ud83d\ude00.pem"}`))
	f.Add([]byte(`{"controllerID":"controller.example","caFile":"/ca","relayCAFile":"/relay-ca.pem"}`))
	f.Add([]byte(`{"controllerID":"controller.example","caFile":"/ca","relayCAFile":"relative.pem"}`))
	f.Add([]byte(`{"controllerID":"controller.example","caFile":"/ca"}`))
	f.Add([]byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca","interfaceName":"zhlab-agent0"}`))
	f.Add([]byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca","interfaceName":null}`))
	f.Add([]byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca","listenPort":51820}`))
	f.Add([]byte(`{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			if cfg != nil || err != ErrInvalidConfig {
				t.Fatal("invalid input returned configuration or unsafe error")
			}
			return
		}
		if cfg == nil || cfg.ListenPort == 0 || len(data) > maxConfigBytes {
			t.Fatal("accepted configuration violates ADR-097 bounds")
		}
		if !validInterfaceName(cfg.InterfaceName) {
			t.Fatal("accepted configuration violates ADR-104 interface bounds")
		}
		if cfg.RelayCAFile != "" && !validAbsolutePath(cfg.RelayCAFile) {
			t.Fatal("accepted configuration violates ADR-177 relayCAFile path rules")
		}
		if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, controlproto.MaxControllerIDBytes); err != nil {
			t.Fatal("accepted invalid controller identity")
		}
	})
}

// AB-17: the resolver has no access control, so it listens on loopback only.
func TestAB17_ParseDNS(t *testing.T) {
	head := `{"controllerID":"controller.example","caFile":"/ca"`
	cfg, err := Parse([]byte(head + `}`))
	if err != nil || cfg.DNSMode != DNSModeAuto || cfg.DNSListen != DefaultDNSListen {
		t.Fatalf("defaults: %+v, %v", cfg, err)
	}
	cfg, err = Parse([]byte(head + `,"dnsMode":"none","dnsListen":"[::1]:5353"}`))
	if err != nil || cfg.DNSMode != DNSModeNone || cfg.DNSListen != "[::1]:5353" {
		t.Fatalf("explicit values: %+v, %v", cfg, err)
	}
	for _, tail := range []string{
		`"dnsMode":""`, `"dnsMode":null`, `"dnsMode":"resolvconf"`, `"dnsMode":true`,
		`"dnsListen":""`, `"dnsListen":"0.0.0.0:53"`, `"dnsListen":"100.64.0.1:53"`, `"dnsListen":"127.0.0.55"`,
		`"dnsListen":"127.0.0.55:0"`, `"dnsListen":"localhost:53"`, `"dnsListen":"[::ffff:127.0.0.1]:53"`,
	} {
		if _, err := Parse([]byte(head + "," + tail + "}")); err == nil {
			t.Errorf("accepted %s", tail)
		}
	}
}
