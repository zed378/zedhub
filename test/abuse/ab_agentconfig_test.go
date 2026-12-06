package abuse

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

func TestAB10_AB21_AgentConfigRejectsMetadataOnlyCA(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "SYNTHETIC_SECRET_CA_PATH")
	if err := os.WriteFile(caPath, []byte("SYNTHETIC_SECRET_CA_CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(config.Config{ControllerURL: "https://controller.example", ControllerID: "controller.example", CAFile: caPath, StateDir: dir, ListenPort: 51820})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	// ADR-102: an unprivileged owner must be refused before CA parsing, and
	// unsupported hosts must not acquire trust through a fallback (AB-10).
	if runtime.GOOS != "linux" {
		if cfg != nil || err == nil {
			t.Fatal("unsupported host accepted root-owned configuration")
		}
		return
	}
	if cfg != nil || err != config.ErrInvalidConfig {
		t.Fatal("metadata-only CA accepted or unsafe diagnostics returned")
	}
}

func TestAB21_AgentConfigErrorsDoNotExposeInput(t *testing.T) {
	secret := "SYNTHETIC_SECRET_AGENT_CONFIG"
	input := []byte(`{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","unknown":"` + secret + `"}`)
	_, err := config.Parse(input)
	if err == nil {
		t.Fatal("Parse accepted unknown field")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("config error exposed synthetic secret: %v", err)
	}
}

func TestAB04_AB21_AgentConfigADR097RejectsUnsafeInput(t *testing.T) {
	base := `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca"`
	for _, suffix := range []string{
		`,"listenPort":65536}`, `,"listenPort":null}`,
		`,"listenPort":51820,"listenPort":1}`,
		`,"controllerID":"SYNTHETIC_SECRET_AGENT_CONFIG"}`,
		`,"nodeID":"SYNTHETIC_SECRET_AGENT_CONFIG"}`,
		`,"networkID":"SYNTHETIC_SECRET_AGENT_CONFIG"}`,
		`,"stateDir":"/` + strings.Repeat("x", 4096) + `"}`,
	} {
		cfg, err := config.Parse([]byte(base + suffix))
		if err == nil || cfg != nil {
			t.Fatal("unsafe configuration was accepted")
		}
		if err != config.ErrInvalidConfig {
			t.Fatal("configuration error must not contain input")
		}
	}
}

func TestAB04_AB21_AgentConfigADR104InterfaceName(t *testing.T) {
	base := `{"controllerURL":"https://controller.example","controllerID":"controller.example","caFile":"/ca"`
	for _, name := range []string{"zedhub0", "zhlab-agent0", "123456789012345", "Z_9-a"} {
		data, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Parse([]byte(base + `,"interfaceName":` + string(data) + `}`))
		if err != nil || cfg.InterfaceName != name {
			t.Fatal("valid ADR-104 interface name rejected")
		}
	}
	cfg, err := config.Parse([]byte(base + `}`))
	if err != nil || cfg.InterfaceName != "zedhub0" {
		t.Fatal("omitted ADR-104 interface name did not use its default")
	}
	for _, field := range []string{
		`"interfaceName":""`, `"interfaceName":null`, `"interfaceName":true`,
		`"interfaceName":"1234567890123456"`, `"interfaceName":"bad/name"`,
		`"interfaceName":"bad name"`, `"interfaceName":"bad\u0000name"`,
		`"interfaceName":"."`, `"interfaceName":".."`, `"interfaceName":"bad:name"`,
		`"interfaceName":"12345678901234\u00e9"`, `"interfaceName":"bad\tname"`,
		`"InterfaceName":"zhlab-a"`, `"interfaceName":"zhlab-a","interface\u004eame":"zhlab-b"`,
		`"interfaceName":"wg.test"`, `"interfaceName":"zhlab-a","interfaceName":"zhlab-b"`,
	} {
		if cfg, err := config.Parse([]byte(base + `,` + field + `}`)); cfg != nil || err != config.ErrInvalidConfig {
			t.Fatal("invalid ADR-104 interface name accepted")
		}
	}
}
