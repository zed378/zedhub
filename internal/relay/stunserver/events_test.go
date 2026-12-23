package stunserver

import (
	"bytes"
	"strings"
	"testing"
)

func TestEventLogger_FeedState(t *testing.T) {
	for category, want := range map[string]string{
		"none":            "event=feed outcome=success reason=none",
		"unauthenticated": "event=feed outcome=failure reason=unauthenticated",
		"tls":             "event=feed outcome=failure reason=tls",
		"raw canary text": "event=feed outcome=failure reason=failure",
	} {
		var out bytes.Buffer
		NewEventLogger(&out).FeedState(category)
		if !strings.Contains(out.String(), want) {
			t.Errorf("FeedState(%q) logged %q, want %q", category, out.String(), want)
		}
		if strings.Contains(out.String(), "canary") {
			t.Errorf("AB-21: raw category reached the log: %q", out.String())
		}
	}
}

func TestEventLogger_RelayEvents(t *testing.T) {
	canary := "synth" + "-" + "198.51.100.7" + "-" + "node-id-canary"

	t.Run("relay_listen", func(t *testing.T) {
		for _, tc := range []struct {
			reason string
			failed bool
			want   string
		}{
			{"none", false, "event=relay_listen outcome=success reason=none"},
			{"none", true, "event=relay_listen outcome=failure reason=failure"},
			{"config", true, "event=relay_listen outcome=failure reason=config"},
			{"unsupported", true, "event=relay_listen outcome=failure reason=unsupported"},
			{"listen", true, "event=relay_listen outcome=failure reason=listen"},
			{"tls", true, "event=relay_listen outcome=failure reason=tls"},
			{"custody", true, "event=relay_listen outcome=failure reason=custody"},
			{"cert", true, "event=relay_listen outcome=failure reason=cert"},
			{"key", true, "event=relay_listen outcome=failure reason=key"},
			{"failure", true, "event=relay_listen outcome=failure reason=failure"},
			{canary, false, "event=relay_listen outcome=failure reason=failure"},
			{canary, true, "event=relay_listen outcome=failure reason=failure"},
		} {
			var out bytes.Buffer
			NewEventLogger(&out).RelayListen(tc.reason, tc.failed)
			got := out.String()
			if !strings.Contains(got, tc.want) {
				t.Errorf("RelayListen(%q, %v) = %q, want %q", tc.reason, tc.failed, got, tc.want)
			}
			if strings.Contains(got, canary) || strings.Contains(got, "198.51.100.7") {
				t.Errorf("AB-21: unknown value reached log: %q", got)
			}
		}
	})

	t.Run("tls_reload", func(t *testing.T) {
		for _, tc := range []struct {
			reason string
			failed bool
			want   string
		}{
			{"none", false, "event=tls_reload outcome=success reason=none"},
			{"none", true, "event=tls_reload outcome=failure reason=failure"},
			{"custody", true, "event=tls_reload outcome=failure reason=custody"},
			{"read", true, "event=tls_reload outcome=failure reason=read"},
			{"pem", true, "event=tls_reload outcome=failure reason=pem"},
			{"cert", true, "event=tls_reload outcome=failure reason=cert"},
			{"key", true, "event=tls_reload outcome=failure reason=key"},
			{"mismatch", true, "event=tls_reload outcome=failure reason=mismatch"},
			{"expired", true, "event=tls_reload outcome=failure reason=expired"},
			{"tls", true, "event=tls_reload outcome=failure reason=tls"},
			{"unsupported", true, "event=tls_reload outcome=failure reason=unsupported"},
			{"failure", true, "event=tls_reload outcome=failure reason=failure"},
			{canary, false, "event=tls_reload outcome=failure reason=failure"},
			{canary, true, "event=tls_reload outcome=failure reason=failure"},
		} {
			var out bytes.Buffer
			NewEventLogger(&out).TLSReload(tc.reason, tc.failed)
			got := out.String()
			if !strings.Contains(got, tc.want) {
				t.Errorf("TLSReload(%q, %v) = %q, want %q", tc.reason, tc.failed, got, tc.want)
			}
			if strings.Contains(got, canary) || strings.Contains(got, "198.51.100.7") {
				t.Errorf("AB-21: unknown value reached log: %q", got)
			}
		}
	})

	t.Run("relay_state", func(t *testing.T) {
		for _, tc := range []struct {
			reason string
			failed bool
			want   string
		}{
			{"none", false, "event=relay_state outcome=success reason=none"},
			{"none", true, "event=relay_state outcome=failure reason=failure"},
			{"state_stale", true, "event=relay_state outcome=failure reason=state_stale"},
			{"state", true, "event=relay_state outcome=failure reason=state"},
			{"feed", true, "event=relay_state outcome=failure reason=feed"},
			{"unauthenticated", true, "event=relay_state outcome=failure reason=unauthenticated"},
			{"clock_skew", true, "event=relay_state outcome=failure reason=clock_skew"},
			{"tls", true, "event=relay_state outcome=failure reason=tls"},
			{"oversized", true, "event=relay_state outcome=failure reason=oversized"},
			{"challenge", true, "event=relay_state outcome=failure reason=challenge"},
			{"canceled", true, "event=relay_state outcome=failure reason=canceled"},
			{"deadline", true, "event=relay_state outcome=failure reason=deadline"},
			{"failure", true, "event=relay_state outcome=failure reason=failure"},
			{canary, false, "event=relay_state outcome=failure reason=failure"},
			{canary, true, "event=relay_state outcome=failure reason=failure"},
		} {
			var out bytes.Buffer
			NewEventLogger(&out).RelayState(tc.reason, tc.failed)
			got := out.String()
			if !strings.Contains(got, tc.want) {
				t.Errorf("RelayState(%q, %v) = %q, want %q", tc.reason, tc.failed, got, tc.want)
			}
			if strings.Contains(got, canary) || strings.Contains(got, "198.51.100.7") {
				t.Errorf("AB-21: unknown value reached log: %q", got)
			}
		}
	})
}
