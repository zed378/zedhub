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
