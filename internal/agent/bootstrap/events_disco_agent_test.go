//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/portmap"
)

func TestAB21_PortMappingEventsUseFixedCategories(t *testing.T) {
	var out bytes.Buffer
	e := NewEventLogger(&out)
	e.PortMapping(portmap.ProtocolPCP, portmap.ReasonActive)
	e.PortMapping(portmap.ProtocolUPnP, portmap.ReasonRefused)
	e.PortMapping(portmap.Protocol(99), portmap.Reason("SYNTHETIC-CANARY 203.0.113.9"))
	(*EventLogger)(nil).PortMapping(portmap.ProtocolPCP, portmap.ReasonLost)
	got := out.String()
	if strings.Contains(got, "CANARY") || strings.Count(got, "\n") != 3 {
		t.Fatal("a free-form value reached the log, or an event is missing")
	}
	for _, want := range []string{
		"event=port_mapping outcome=success reason=active protocol=pcp",
		"event=port_mapping outcome=failure reason=refused protocol=upnp",
		"event=port_mapping outcome=failure reason=other protocol=none",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestAB21_DiscoEventsUseFixedCategories(t *testing.T) {
	var out bytes.Buffer
	e := NewEventLogger(&out)
	e.Disco("disco_probe", "auth_failed", true)
	e.Disco("disco_hint", "SYNTHETIC-CANARY 203.0.113.9", true)
	e.Disco("SYNTHETIC-CANARY", "none", false)
	(*EventLogger)(nil).Disco("disco_key", "refused", true)
	got := out.String()
	if strings.Contains(got, "CANARY") || strings.Contains(got, "203.0.113.9") {
		t.Fatal("a free-form value reached the log")
	}
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, "event=disco_probe outcome=failure reason=auth_failed") || !strings.Contains(got, "event=disco_hint outcome=failure reason=other") {
		t.Fatalf("unexpected events: %d lines", strings.Count(got, "\n"))
	}
}
