package config

import (
	"strings"
	"testing"
)

func TestParseAcceptsDocumentedFieldsAndDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem","proxyFile":"/etc/zedhub/proxy.json","stateDir":"/var/lib/zedhub/agent","operatorGroup":"zedhub"}`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.ControllerURL != "https://controller.example" || cfg.CAFile != "/etc/zedhub/ca.pem" || cfg.ProxyFile != "/etc/zedhub/proxy.json" || cfg.StateDir != "/var/lib/zedhub/agent" || cfg.OperatorGroup != "zedhub" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	cfg, err = Parse([]byte(`{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem"}`))
	if err != nil {
		t.Fatalf("Parse() with defaults error = %v", err)
	}
	if cfg.StateDir != DefaultStateDir || cfg.ProxyFile != "" || cfg.OperatorGroup != "" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestParseRejectsUnknownDuplicateAndOversizedFields(t *testing.T) {
	for name, input := range map[string]string{
		"unknown":   `{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem","secret":"SYNTHETIC_SECRET_CONFIG"}`,
		"duplicate": `{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem","caFile":"SYNTHETIC_SECRET_CONFIG"}`,
		"oversized": `{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem","stateDir":"` + strings.Repeat("x", maxConfigBytes) + `"}`,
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
		`{"controllerURL":"http://controller.example","caFile":"/etc/zedhub/ca.pem"}`,
		`{"controllerURL":"https://controller.example/path","caFile":"/etc/zedhub/ca.pem"}`,
		`{"controllerURL":"https://controller.example","caFile":"relative.pem"}`,
		`{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem","operatorGroup":"bad/group"}`,
	} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Fatalf("Parse() accepted invalid input %s", input)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"controllerURL":"https://controller.example","caFile":"/etc/zedhub/ca.pem"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
