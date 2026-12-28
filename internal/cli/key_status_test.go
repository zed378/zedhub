package cli

import (
	"strings"
	"testing"
)

func TestStatusTextShowsOwnKeyExpiry(t *testing.T) {
	text := statusText(statusResult{State: "connected", KeyExpires: 1700000000, KeyExpiringSoon: true, KeyChangePending: true, DNSState: "active", DNSBaseDomain: "zedhub.internal"})
	for _, want := range []string{"Node key expires: 2023-11-14T22:13:20Z", "zedhub up --reauth", "New keys wait", "Internal DNS: active (zedhub.internal)"} {
		if !strings.Contains(text, want) {
			t.Fatalf("status lacks %q:\n%s", want, text)
		}
	}
	if text := statusText(statusResult{State: "down"}); strings.Contains(text, "key") {
		t.Fatalf("status without a known expiry mentions a key:\n%s", text)
	}
}
