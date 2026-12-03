package abuse

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/transport"
)

func TestAB15_ControlTransport_SharedEndpointSurfaceIsolation(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:   &mockNetmapStreamer{},
	})

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    pki.caPool,
				ServerName: "controller.test",
				NextProtos: []string{"h2"},
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 3 * time.Second,
	}
	base := "https://" + ln.Addr().String()

	// 1. /healthz returns liveness only without membership/secrets.
	resp, err := client.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), abCtrlNodeUUID) {
		t.Fatalf("/healthz unexpected status=%d body=%s", resp.StatusCode, string(body))
	}

	// 2. gRPC Content-Type rejected on /api/v1/* and /healthz (AB-15).
	for _, path := range []string{"/api/v1/networks", "/healthz", "/unknown"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, base+path, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/grpc")
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("POST %s with application/grpc status = %d, want 415", path, r.StatusCode)
		}
	}

	// 3. Non-gRPC Content-Type and GET rejected on /zedhub.control.v1.* path.
	reqGet, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/zedhub.control.v1.ControlService/Connect", nil)
	rGet, err := client.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = rGet.Body.Close()
	if rGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET gRPC route status = %d, want 405", rGet.StatusCode)
	}

	reqJSON, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/zedhub.control.v1.ControlService/Connect", strings.NewReader("{}"))
	reqJSON.Header.Set("Content-Type", "application/json")
	rJSON, err := client.Do(reqJSON)
	if err != nil {
		t.Fatal(err)
	}
	_ = rJSON.Body.Close()
	if rJSON.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("POST gRPC route with application/json status = %d, want 415", rJSON.StatusCode)
	}

	// 4. Reserved P4 console path returns 404 in P1.
	rConsole, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = rConsole.Body.Close()
	if rConsole.StatusCode != http.StatusNotFound {
		t.Fatalf("GET / status = %d, want 404", rConsole.StatusCode)
	}

	// 5. /api/v1 stays denied without handler.
	rAPI, err := client.Get(base + "/api/v1/networks")
	if err != nil {
		t.Fatal(err)
	}
	_ = rAPI.Body.Close()
	if rAPI.StatusCode != http.StatusForbidden {
		t.Fatalf("GET /api/v1/networks status = %d, want 403", rAPI.StatusCode)
	}
}
