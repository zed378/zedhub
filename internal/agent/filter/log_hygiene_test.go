package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// AB-21: process-start errors must not disclose operator paths or command names.
func TestAB21_NFTStartFailureHidesExecutablePath(t *testing.T) {
	const canary = "SYNTHETIC_U324_PRIVATE_PATH"
	for _, operation := range []string{"readback", "refusal-close"} {
		t.Run(operation, func(t *testing.T) {
			m, err := newNFTManager(Config{
				TableName: "zhlab-smoke", InterfaceName: "zhlab-wg",
				NFTBinary: filepath.Join(t.TempDir(), canary, "missing-nft"),
			})
			if err != nil {
				t.Fatal("manager setup failed")
			}
			m.owned, m.versionChecked = true, true
			if operation == "refusal-close" {
				m.versionRefused = true
				err = m.CloseGateOnVersionRefusal(context.Background())
			} else {
				err = m.CloseGate(context.Background())
			}
			if !errors.Is(err, ErrTransactionFailed) {
				t.Fatal("process-start failure lost its category")
			}
			if strings.Contains(fmt.Sprintf("%v %+v %s %q", err, err, err, err), canary) {
				t.Fatal("process-start failure disclosed executable path")
			}
			if m.unknown {
				t.Fatal("failure before process start reported an unknown write outcome")
			}
		})
	}
}

// AB-21: malformed host readback must not echo arbitrary peer or field values.
func TestAB21_ReadbackRejectsCanaries(t *testing.T) {
	const canary = "SYNTHETIC_U324_PEER_TOKEN"
	raw := readFixture(t, "sets")
	for _, changed := range [][]byte{
		[]byte(`{"nftables":[{"` + canary + `":{}}]}`),
		bytes.ReplaceAll(raw, []byte("100.64.0.2"), []byte(canary)),
		bytes.ReplaceAll(raw, []byte("echo_in"), []byte(canary)),
		[]byte(`{"nftables":["` + canary + `"`),
	} {
		if bytes.Equal(changed, raw) {
			t.Fatal("canary mutation did not alter the fixture")
		}
		snap, err := ParseAndVerifyTableJSON(changed, "zhlab-smoke", "zhlab-wg")
		if snap != nil || !errors.Is(err, ErrReadbackMismatch) {
			t.Fatal("unsafe readback was not rejected")
		}
		if strings.Contains(fmt.Sprintf("%v %+v", err, err), canary) {
			t.Fatal("readback error disclosed raw input")
		}
	}
}

// AB-21: accepted observational metadata never becomes a diagnostic label.
func TestAB21_ReadbackDiagnosticsExcludeMetadata(t *testing.T) {
	const canary = "synthetic-u324-route.example.invalid"
	var root map[string][]map[string]any
	if err := json.Unmarshal(readFixture(t, "closed"), &root); err != nil {
		t.Fatal("fixture decode failed")
	}
	entries := root["nftables"][:0]
	for _, entry := range root["nftables"] {
		if _, isMeta := entry["metainfo"]; !isMeta {
			entries = append(entries, entry)
		}
	}
	root["nftables"] = append(entries, map[string]any{"metainfo": map[string]any{
		"version": supportedNFTVersion, "release_name": canary, "json_schema_version": 1,
	}})
	raw, err := json.Marshal(root)
	if err != nil {
		t.Fatal("fixture encode failed")
	}
	snap, err := ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg")
	if err != nil {
		t.Fatal("valid observational metadata rejected")
	}
	if strings.Contains(fmt.Sprintf("%+v", snap.Diagnostics), canary) {
		t.Fatal("diagnostics disclosed observational metadata")
	}
	if len(snap.Diagnostics.ChainDrops) == 0 {
		t.Fatal("fixture did not exercise diagnostic counters")
	}
	for chain := range snap.Diagnostics.ChainDrops {
		if _, base := expectedBaseChains[chain]; !base && !slices.Contains(expectedRegularChains, chain) {
			t.Fatal("diagnostics included an unverified chain")
		}
	}
}
