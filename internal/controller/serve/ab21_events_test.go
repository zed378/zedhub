package serve

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ADR-125: host timezone must not change the controller logging contract.
func TestEventLoggerTimestampUTC(t *testing.T) {
	var out bytes.Buffer
	events := NewEventLogger(&out)
	stamp := time.Date(2026, 12, 7, 13, 14, 15, 0, time.FixedZone("synthetic", 7*60*60))
	record := slog.NewRecord(stamp, slog.LevelInfo, "controller event", 0)
	if err := events.logger.Handler().Handle(t.Context(), record); err != nil {
		t.Fatal("write event record")
	}
	if !strings.Contains(out.String(), "time=2026-12-07T06:14:15.000Z ") {
		t.Fatal("event timestamp was not normalized to UTC")
	}
}

// AB-21: status details and attacker-supplied categories must not enter logs.
func TestAB21_EventLoggerRejectsUntrustedDetails(t *testing.T) {
	const canary = "synthetic-event-secret-canary\nevent=forged"
	for _, code := range []codes.Code{codes.Unauthenticated, codes.ResourceExhausted, codes.InvalidArgument} {
		var out bytes.Buffer
		events := NewEventLogger(&out)
		err := status.Error(code, canary)
		events.Start(err)
		events.Listen(err)
		events.HistoryEpoch(err)
		events.Shutdown(err)
		events.StreamClose(err)
		events.Publish(err)
		events.Rejection(canary, canary)
		got := out.String()
		if strings.Contains(got, "synthetic") || strings.Contains(got, "forged") {
			t.Fatal("event log leaked untrusted status or category data")
		}
		if strings.Count(got, "\n") != 7 || !strings.Contains(got, "event=unknown outcome=failure reason=unknown") {
			t.Fatal("expected seven bounded failure events including unknown rejection")
		}
	}
}
