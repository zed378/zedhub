package control

import (
	"strings"
	"testing"
)

// TestAB04_LimitControllerURLByteBoundary verifies ParseControllerURL accepts a valid
// HTTPS origin of exactly maxControllerURLBytes and rejects one byte more (ADR-039, AB-04).
func TestAB04_LimitControllerURLByteBoundary(t *testing.T) {
	makeURL := func(total int) string {
		const prefix, suffix = "https://", ".example"
		bodyLen := total - len(prefix) - len(suffix)
		var b strings.Builder
		b.WriteString(prefix)
		// Keep DNS labels <= 60 chars so the host stays structurally valid.
		for rem := bodyLen; rem > 0; {
			if b.Len() > len(prefix) {
				b.WriteByte('.')
				rem--
				if rem == 0 {
					b.WriteByte('a')
					break
				}
			}
			chunk := min(rem, 60)
			if rem-chunk == 1 {
				chunk--
			}
			b.WriteString(strings.Repeat("a", chunk))
			rem -= chunk
		}
		b.WriteString(suffix)
		return b.String()
	}

	atLimit := makeURL(maxControllerURLBytes)
	if len(atLimit) != maxControllerURLBytes {
		t.Fatalf("fixture length = %d, want %d", len(atLimit), maxControllerURLBytes)
	}
	if _, err := ParseControllerURL(atLimit); err != nil {
		t.Fatalf("ParseControllerURL rejected URL at maxControllerURLBytes: %v", err)
	}

	over := makeURL(maxControllerURLBytes + 1)
	if len(over) != maxControllerURLBytes+1 {
		t.Fatalf("fixture length = %d, want %d", len(over), maxControllerURLBytes+1)
	}
	if _, err := ParseControllerURL(over); err == nil {
		t.Fatalf("ParseControllerURL accepted URL at maxControllerURLBytes+1")
	}
}

// TestAB04_LimitHTTPConnectResponseByteBoundary verifies ParseHTTPConnectResponse accepts
// a valid header block (including the terminating CRLFCRLF) of exactly
// maxProxyResponseBytes and rejects one byte more (ADR-050, AB-04).
func TestAB04_LimitHTTPConnectResponseByteBoundary(t *testing.T) {
	makeResp := func(total int) string {
		const prefix = "HTTP/1.1 200 OK\r\nX-Pad: "
		const suffix = "\r\n\r\n"
		return prefix + strings.Repeat("a", total-len(prefix)-len(suffix)) + suffix
	}

	atLimit := makeResp(maxProxyResponseBytes)
	if len(atLimit) != maxProxyResponseBytes {
		t.Fatalf("fixture length = %d, want %d", len(atLimit), maxProxyResponseBytes)
	}
	if err := ParseHTTPConnectResponse(strings.NewReader(atLimit)); err != nil {
		t.Fatalf("ParseHTTPConnectResponse rejected response at maxProxyResponseBytes: %v", err)
	}

	over := makeResp(maxProxyResponseBytes + 1)
	if len(over) != maxProxyResponseBytes+1 {
		t.Fatalf("fixture length = %d, want %d", len(over), maxProxyResponseBytes+1)
	}
	if err := ParseHTTPConnectResponse(strings.NewReader(over)); err == nil {
		t.Fatalf("ParseHTTPConnectResponse accepted response at maxProxyResponseBytes+1")
	}
}

// TestAB04_LimitProxyConfigValidPayloadByteBoundary complements TestAB04_ProxyJSONContract
// by using maxProxyConfigBytes directly with otherwise valid JSON on both sides
// of the limit (ADR-093, AB-04).
func TestAB04_LimitProxyConfigValidPayloadByteBoundary(t *testing.T) {
	const base = `{"url":"http://proxy.example"}`
	atLimit := base + strings.Repeat(" ", maxProxyConfigBytes-len(base))
	if _, err := ParseProxyConfig([]byte(atLimit), nil); err != nil {
		t.Fatalf("ParseProxyConfig rejected valid JSON at maxProxyConfigBytes: %v", err)
	}
	if _, err := ParseProxyConfig([]byte(atLimit+" "), nil); err == nil {
		t.Fatalf("ParseProxyConfig accepted valid JSON at maxProxyConfigBytes+1")
	}
}
