package filter

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// linkPresent reports whether an interface of this name exists.
func linkPresent(name string) (bool, error) {
	links, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, link := range links {
		if link.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// leftoverOfRenamedInterface reports whether the table is exactly the one that
// this agent makes, but for an interface that no longer exists. A killed agent
// leaves such a table, and a later change of interfaceName must not block the
// next start (ADR-239). A table of an existing interface may belong to a running
// agent and stays untouched.
func (m *nftManager) leftoverOfRenamedInterface(ctx context.Context) (bool, error) {
	raw, _, err := m.runNFT(ctx, nil, "-j", "-t", "list", "table", "inet", m.table)
	if err != nil {
		return false, err
	}
	old, ok := listedInterface(raw)
	if !ok || old == m.ifname {
		return false, nil
	}
	// The name came from the listing, so every object and rule must match it.
	if _, err := parseAndVerifyStructureJSON(raw, m.table, old); err != nil {
		return false, nil //nolint:nilerr // Another table is a normal answer here.
	}
	present, err := m.linkPresent(old)
	if err != nil {
		return false, fmt.Errorf("%w: list interfaces: %w", ErrOwnershipCollision, err)
	}
	return !present, nil
}

// listedInterface returns the interface name that the rules compare with, if
// there is exactly one.
func listedInterface(raw []byte) (string, bool) {
	if len(raw) > MaxNFTReadbackBytes {
		return "", false
	}
	var root nftJSONRoot
	if json.Unmarshal(raw, &root) != nil {
		return "", false
	}
	found := ""
	for _, entry := range root.NFTables {
		if entry.Rule == nil {
			continue
		}
		for _, expr := range entry.Rule.Expr {
			var e struct {
				Match *struct {
					Left struct {
						Meta struct {
							Key string `json:"key"`
						} `json:"meta"`
					} `json:"left"`
					Right json.RawMessage `json:"right"`
				} `json:"match"`
			}
			// Other expressions have other shapes; the caller checks them all.
			if json.Unmarshal(expr, &e) != nil || e.Match == nil {
				continue
			}
			if key := e.Match.Left.Meta.Key; key != "iifname" && key != "oifname" {
				continue
			}
			var name string
			// "@name" is a set, not an interface.
			if json.Unmarshal(e.Match.Right, &name) != nil || strings.HasPrefix(name, "@") {
				continue
			}
			if found != "" && name != found {
				return "", false
			}
			found = name
		}
	}
	return found, ValidateInterfaceName(found) == nil
}
