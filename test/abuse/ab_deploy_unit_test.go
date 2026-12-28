package abuse

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAB20_DeployUnitHardening guards the packaged local privilege boundary (ADR-044/073).
func TestAB20_DeployUnitHardening(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", "zedhubd.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit, err := parseAgentServiceUnit(data)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"Unit.After":                       "network-online.target",
		"Unit.Wants":                       "network-online.target",
		"Service.Type":                     "simple",
		"Service.User":                     "root",
		"Service.Group":                    "root",
		"Service.ExecStart":                "/usr/local/bin/zedhubd --config /etc/zedhub/agent.json --socket /run/zedhub/agent.sock",
		"Service.Restart":                  "on-failure",
		"Service.RestartSec":               "2s",
		"Service.StateDirectory":           "zedhub/agent",
		"Service.StateDirectoryMode":       "0700",
		"Service.RuntimeDirectory":         "zedhub",
		"Service.RuntimeDirectoryMode":     "0755",
		"Service.RuntimeDirectoryPreserve": "yes",
		"Service.UMask":                    "0077",
		"Service.KillSignal":               "SIGTERM",
		"Service.KillMode":                 "control-group",
		"Service.TimeoutStopSec":           "25s",
		"Service.CapabilityBoundingSet":    "CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN CAP_NET_BIND_SERVICE",
		"Service.NoNewPrivileges":          "yes",
		"Service.ProtectSystem":            "strict",
		"Service.ProtectHome":              "yes",
		"Service.PrivateTmp":               "yes",
		"Service.PrivateDevices":           "no",
		"Service.DevicePolicy":             "closed",
		"Service.DeviceAllow":              "/dev/net/tun rw",
		"Service.PrivateNetwork":           "no",
		"Service.PrivateUsers":             "no",
		"Service.RestrictNamespaces":       "yes",
		"Service.ProtectKernelTunables":    "yes",
		"Service.ProtectKernelModules":     "yes",
		"Service.ProtectKernelLogs":        "yes",
		"Service.ProtectControlGroups":     "yes",
		"Service.RestrictAddressFamilies":  "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"Service.RestrictRealtime":         "yes",
		"Service.LockPersonality":          "yes",
		"Service.MemoryDenyWriteExecute":   "yes",
		"Service.LimitCORE":                "0",
		"Install.WantedBy":                 "multi-user.target",
	}
	for key, value := range want {
		if unit[key] != value {
			t.Errorf("%s: got %q, want %q", key, unit[key], value)
		}
	}
	// P1-15: unknown directives need review instead of silently extending privileges or commands.
	for key := range unit {
		if key != "Unit.Description" {
			if _, ok := want[key]; !ok {
				t.Errorf("unreviewed service directive %s", key)
			}
		}
	}
}

// TestAB21_DeployUnitContainsNoCredentials keeps packaging free of secret-bearing inputs (SC-11).
func TestAB21_DeployUnitContainsNoCredentials(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", "zedhubd.service"))
	if err != nil {
		t.Fatal(err)
	}
	// P1-15: an ASCII-only unit with no credential directives or opaque values is auditable.
	for _, b := range data {
		if b > 126 || b < 32 && b != '\n' && b != '\r' && b != '\t' {
			t.Fatal("service contains non-text content")
		}
	}
	lower := strings.ToLower(string(data))
	for _, forbidden := range []string{"private key", "zhpa_", "synthetic_secret_", "password=", "token=", "secret=", "environment=", "environmentfile=", "loadcredential=", "setcredential="} {
		if strings.Contains(lower, forbidden) {
			t.Fatal("service contains a forbidden credential marker or input")
		}
	}
}

// parseAgentServiceUnit intentionally accepts only the bounded packaging subset checked by P1-15.
func parseAgentServiceUnit(data []byte) (map[string]string, error) {
	if len(data) > 16*1024 {
		return nil, fmt.Errorf("service unit exceeds test parser limit")
	}
	values := make(map[string]string)
	section := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 1024), 4096)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if line == "[Unit]" || line == "[Service]" || line == "[Install]" {
			section = line[1 : len(line)-1]
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" || strings.TrimSpace(key) == "" || strings.Contains(line, "\\") {
			return nil, fmt.Errorf("unsupported service syntax")
		}
		name := section + "." + strings.TrimSpace(key)
		if _, exists := values[name]; exists {
			return nil, fmt.Errorf("duplicate service directive")
		}
		values[name] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read service unit: %w", err)
	}
	return values, nil
}

func FuzzDeployUnitParser(f *testing.F) {
	f.Add([]byte("[Service]\nUser=root\n"))
	f.Add([]byte("[Service]\nUser=root\nUser=nobody\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseAgentServiceUnit(data)
	})
}
