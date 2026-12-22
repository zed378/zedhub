package config

import (
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

// TestAB04_LimitInterfaceNameByteBoundary verifies Parse accepts interfaceName at
// maxInterfaceNameBytes and rejects one byte more (ADR-104, AB-04).
func TestAB04_LimitInterfaceNameByteBoundary(t *testing.T) {
	makeCfg := func(ifname string) []byte {
		return []byte(`{"controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","interfaceName":"` + ifname + `"}`)
	}
	if _, err := Parse(makeCfg(strings.Repeat("a", maxInterfaceNameBytes))); err != nil {
		t.Fatalf("Parse rejected interfaceName at maxInterfaceNameBytes: %v", err)
	}
	if _, err := Parse(makeCfg(strings.Repeat("a", maxInterfaceNameBytes+1))); err == nil {
		t.Fatalf("Parse accepted interfaceName at maxInterfaceNameBytes+1")
	}
}

// TestAB04_LimitControllerIDByteBoundary verifies Parse accepts controllerID at
// controlproto.MaxControllerIDBytes and rejects one byte more (ADR-054, AB-04).
func TestAB04_LimitControllerIDByteBoundary(t *testing.T) {
	makeCfg := func(id string) []byte {
		return []byte(`{"controllerID":"` + id + `","caFile":"/etc/zedhub/ca.pem"}`)
	}
	if _, err := Parse(makeCfg(strings.Repeat("c", controlproto.MaxControllerIDBytes))); err != nil {
		t.Fatalf("Parse rejected controllerID at MaxControllerIDBytes: %v", err)
	}
	if _, err := Parse(makeCfg(strings.Repeat("c", controlproto.MaxControllerIDBytes+1))); err == nil {
		t.Fatalf("Parse accepted controllerID at MaxControllerIDBytes+1")
	}
}

// TestAB04_LimitOperatorGroupByteBoundary checks the hardcoded 255-byte operatorGroup
// bound in validGroup (config.go:204) at exact limit and limit+1 (AB-04).
func TestAB04_LimitOperatorGroupByteBoundary(t *testing.T) {
	const maxGroupBytes = 255
	makeCfg := func(group string) []byte {
		return []byte(`{"controllerID":"controller.example","caFile":"/etc/zedhub/ca.pem","operatorGroup":"` + group + `"}`)
	}
	if _, err := Parse(makeCfg(strings.Repeat("g", maxGroupBytes))); err != nil {
		t.Fatalf("Parse rejected operatorGroup at 255 bytes: %v", err)
	}
	if _, err := Parse(makeCfg(strings.Repeat("g", maxGroupBytes+1))); err == nil {
		t.Fatalf("Parse accepted operatorGroup at 256 bytes")
	}
}
