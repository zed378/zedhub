package serve

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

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
