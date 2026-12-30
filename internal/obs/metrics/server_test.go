package metrics

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, r *Registry, refresh func()) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	s, err := Listen(ctx, netip.MustParseAddrPort("127.0.0.1:0"), r, refresh)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(cancel)
	return s.Addr().String(), cancel, done
}

func request(t *testing.T, method, url string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestServer(t *testing.T) {
	r := registry(t, 5)
	register(t, r, Definition{Name: "zedhub_test", Kind: Gauge})
	n := 0.0
	addr, cancel, done := serve(t, r, func() { n++; _ = r.Set("zedhub_test", nil, n) })
	for _, want := range []string{"zedhub_test 1\n", "zedhub_test 2\n"} {
		resp, body := request(t, http.MethodGet, "http://"+addr+"/metrics")
		if resp.StatusCode != http.StatusOK || !strings.HasSuffix(body, want) || resp.Header.Get("Content-Type") != contentType {
			t.Fatalf("answer %d %q %v", resp.StatusCode, body, resp.Header)
		}
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/metrics", http.StatusMethodNotAllowed}, {http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/metrics/x", http.StatusNotFound}, {http.MethodGet, "/debug/pprof/", http.StatusNotFound},
	} {
		if resp, body := request(t, tc.method, "http://"+addr+tc.path); resp.StatusCode != tc.want || strings.Contains(body, "zedhub_") {
			t.Errorf("%s %s: %d %q", tc.method, tc.path, resp.StatusCode, body)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAB21_ListenAddress(t *testing.T) {
	for _, s := range []string{"127.0.0.1:9100", "127.0.0.9:1", "[::1]:9100"} {
		if _, err := ParseListen(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", ":9100", "0.0.0.0:9100", "[::]:9100", "10.0.0.1:9100", "100.64.0.1:9100", "203.0.113.9:9100",
		"localhost:9100", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:99999", "[::ffff:10.0.0.1]:9100", "[::1%lo]:9100"} {
		if _, err := ParseListen(s); !errors.Is(err, ErrListen) || s != "" && strings.Contains(err.Error(), s) {
			t.Errorf("%q: %v", s, err)
		}
	}
	if _, err := Listen(t.Context(), netip.MustParseAddrPort("0.0.0.0:0"), registry(t, 1), nil); !errors.Is(err, ErrListen) {
		t.Fatalf("every address: %v", err)
	}
}

// AB-05: silent collectors use up the connections, but neither the counters nor
// the shutdown wait for them.
func TestAB05_SilentCollectors(t *testing.T) {
	r := registry(t, 5)
	register(t, r, Definition{Name: "zedhub_test", Kind: Counter})
	addr, cancel, done := serve(t, r, nil)
	var dialer net.Dialer
	for range maxConnections + 3 {
		c, err := dialer.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if _, err := c.Write([]byte("GET /metrics HTTP/1.1\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Add("zedhub_test", nil, 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the shutdown waited for a collector")
	}
}

func TestAB05_LargeRequest(t *testing.T) {
	r := registry(t, 5)
	addr, _, _ := serve(t, r, nil)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Large", strings.Repeat("a", 64<<10))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return // The server may close before the client has sent everything.
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestHistogram(t *testing.T) {
	r := registry(t, 5)
	register(t, r, Definition{Name: "zedhub_wait_seconds", Help: "Wait.", Kind: Histogram, Bounds: []float64{0.1, 1}})
	for _, v := range []float64{0, 0.1, 0.5, 1, 7} {
		if err := r.Observe("zedhub_wait_seconds", v); err != nil {
			t.Fatal(err)
		}
	}
	want := "# HELP zedhub_wait_seconds Wait.\n# TYPE zedhub_wait_seconds histogram\n" +
		"zedhub_wait_seconds_bucket{le=\"0.1\"} 2\nzedhub_wait_seconds_bucket{le=\"1\"} 4\nzedhub_wait_seconds_bucket{le=\"+Inf\"} 5\n" +
		"zedhub_wait_seconds_sum 8.6\nzedhub_wait_seconds_count 5\n"
	if got := string(r.Text()); got != want {
		t.Fatalf("got:\n%s", got)
	}
	if err := errors.Join(r.Observe("zedhub_wait_seconds", -1), r.Set("zedhub_wait_seconds", nil, 1), r.Add("zedhub_wait_seconds", nil, 1)); err == nil || string(r.Text()) != want {
		t.Fatal("an invalid update changed the histogram")
	}
	if err := r.Register(Definition{Name: "zedhub_more", Kind: Gauge}); !errors.Is(err, ErrCardinality) {
		t.Fatalf("the samples of the histogram were not counted: %v", err)
	}
	for _, d := range []Definition{
		{Bounds: nil}, {Bounds: []float64{1, 1}}, {Bounds: []float64{2, 1}}, {Bounds: []float64{1}, Labels: map[string][]string{"reason": {"a"}}},
	} {
		d.Name, d.Kind = "zedhub_bad", Histogram
		if err := registry(t, 9).Register(d); !errors.Is(err, ErrDefinition) {
			t.Errorf("%+v: %v", d, err)
		}
	}
}

func TestSetTotal(t *testing.T) {
	r := registry(t, 1)
	register(t, r, Definition{Name: "zedhub_test_total", Kind: Counter})
	for _, v := range []uint64{5, 3, 7} {
		if err := r.SetTotal("zedhub_test_total", nil, v); err != nil {
			t.Fatal(err)
		}
	}
	if got := string(r.Text()); !strings.HasSuffix(got, "zedhub_test_total 7\n") {
		t.Fatalf("got %q", got)
	}
}
