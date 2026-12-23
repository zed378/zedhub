//go:build linux

package bootstrap

import (
	"bytes"
	"strings"
	"testing"
)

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
