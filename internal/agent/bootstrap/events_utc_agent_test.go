//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// ADR-125/AB-21: host timezone must not change the event timestamp contract.
func TestAB21_EventTimestampUTC(t *testing.T) {
	var out bytes.Buffer
	events := NewEventLogger(&out)
	stamp := time.Date(2026, 12, 8, 12, 34, 56, 0, time.FixedZone("synthetic", 7*60*60))
	record := slog.NewRecord(stamp, slog.LevelInfo, "agent event", 0)
	if err := events.logger.Handler().Handle(context.Background(), record); err != nil {
		t.Fatal("event handler failed")
	}
	if !strings.HasPrefix(out.String(), "time=2026-12-08T05:34:56.000Z ") {
		t.Fatal("event timestamp is not UTC")
	}
}
