package config

import (
	"encoding/json"
	"testing"
)

func TestADR104InterfaceName(t *testing.T) {
	base := `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca"`
	for _, name := range []string{"zedhub0", "zhlab-agent0", "123456789012345", "Z_9-a"} {
		encoded, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := Parse([]byte(base + `,"interfaceName":` + string(encoded) + `}`))
		if err != nil {
			t.Fatalf("valid interface name rejected: %v", err)
		}
		if cfg.InterfaceName != name {
			t.Fatal("configured interface name was not preserved")
		}
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if fields["interfaceName"] != name {
			t.Fatal("configured interface name was not preserved")
		}
	}
	cfg, err := Parse([]byte(base + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InterfaceName != DefaultInterfaceName {
		t.Fatal("omitted interface name did not use its default")
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["interfaceName"] != "zedhub0" {
		t.Fatal("omitted interface name did not default to zedhub0")
	}
}

func TestAB04_AB21_ADR104RejectsInvalidInterfaceName(t *testing.T) {
	base := `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca"`
	for _, value := range []string{
		`""`, `null`, `true`, `0`, `[]`, `{}`, `"."`, `".."`,
		`"1234567890123456"`, `"12345678901234é"`, `"bad/name"`, `"bad:name"`,
		`"bad name"`, `"bad\tname"`, `"bad\nname"`, `"bad\rname"`,
		`"bad\u000bname"`, `"bad\fname"`, `"bad\u0000name"`,
		`"zhlab-one","interfaceName":"zhlab-two"`,
		`"zhlab-one","interface\u004eame":"zhlab-two"`,
	} {
		if cfg, err := Parse([]byte(base + `,"interfaceName":` + value + `}`)); cfg != nil || err != ErrInvalidConfig {
			t.Fatal("invalid interface name returned configuration or unsafe error")
		}
	}
	if cfg, err := Parse([]byte(base + `,"InterfaceName":"zhlab-one"}`)); cfg != nil || err != ErrInvalidConfig {
		t.Fatal("case-mismatched interface field accepted")
	}
}
