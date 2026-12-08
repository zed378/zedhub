package control

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// ADR-039/AB-04: normalization must produce the same TLS and CONNECT authority
// when a validated origin is persisted and parsed again.
func FuzzControllerURLNormalization(f *testing.F) {
	for _, raw := range []string{"https://controller.example", "HTTPS://CONTROLLER.EXAMPLE:0443/", "https://[2001:db8::1]:8443", "", "http://controller.example", strings.Repeat("x", maxControllerURLBytes+1)} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		first, err := ParseControllerURL(raw)
		if err != nil {
			return
		}
		second, err := ParseControllerURL(first.Origin)
		if err != nil || *first != *second || first.Authority() != second.Authority() {
			t.Fatal("accepted controller origin is not stable across normalization")
		}
	})
}

// ADR-093/AB-21: parsing may remove one line ending, but must preserve every
// credential byte in the Basic header without printing those bytes on failure.
func FuzzProxyCredentialRoundTrip(f *testing.F) {
	for _, raw := range [][]byte{[]byte("agent:synthetic"), []byte("agent:synthetic:colon\r\n"), []byte("agent:\n"), []byte("a:" + strings.Repeat("x", maxProxyCredsBytes-2)), {}, []byte("a:b\n\n")} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		credentials, err := ParseProxyCredentials(raw)
		if err != nil {
			return
		}
		if len(raw) > maxProxyCredsBytes {
			t.Fatal("oversized credentials accepted")
		}
		canonical := bytes.TrimSuffix(raw, []byte("\n"))
		if len(canonical) != len(raw) {
			canonical = bytes.TrimSuffix(canonical, []byte("\r"))
		}
		header := credentials.authHeader()
		if !strings.HasPrefix(header, "Basic ") {
			t.Fatal("accepted credentials have no Basic header")
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
		if err != nil || !bytes.Equal(decoded, canonical) {
			t.Fatal("credential bytes changed in the authentication header")
		}
		repeated, err := ParseProxyCredentials(decoded)
		if err != nil || repeated.authHeader() != header {
			t.Fatal("canonical credentials did not round trip")
		}
	})
}

// ADR-050/AB-04: CONNECT header parsing must leave tunneled bytes untouched,
// including when an oversized or malformed proxy response is rejected.
func FuzzHTTPConnectReadBoundary(f *testing.F) {
	for _, raw := range []string{"HTTP/1.1 200 OK\r\n\r\nsynthetic TLS bytes", "HTTP/1.0 200\r\n\r\n", "HTTP/1.1 407 Refused\r\n\r\n", "", strings.Repeat("x", maxProxyResponseBytes+1)} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		r := strings.NewReader(raw)
		err := ParseHTTPConnectResponse(r)
		consumed := len(raw) - r.Len()
		if consumed > maxProxyResponseBytes {
			t.Fatal("CONNECT parser exceeded its read budget")
		}
		prefix := raw[:min(len(raw), maxProxyResponseBytes)]
		end := strings.Index(prefix, "\r\n\r\n")
		if end >= 0 && consumed != end+4 {
			t.Fatal("CONNECT parser consumed bytes beyond the first header block")
		}
		if err == nil && end < 0 {
			t.Fatal("CONNECT parser accepted an unterminated header")
		}
	})
}
