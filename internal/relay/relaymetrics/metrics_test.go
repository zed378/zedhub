package relaymetrics

import (
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relay/stunserver"
)

func samples(t *testing.T, text []byte) map[string]float64 {
	t.Helper()
	out := make(map[string]float64)
	for line := range strings.SplitSeq(string(text), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Fields(line)
		if len(p) != 2 {
			t.Fatal("invalid sample")
		}
		n, err := strconv.ParseFloat(p[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := out[p[0]]; ok {
			t.Fatal("duplicate sample")
		}
		out[p[0]] = n
	}
	return out
}

func fullSources() Sources {
	return Sources{
		Forward:           func() forward.Stats { return forward.Stats{} },
		STUN:              func() stunserver.Stats { return stunserver.Stats{} },
		StateFresh:        func() bool { return false },
		CertificateExpiry: func() time.Time { return time.Time{} },
	}
}

func TestCatalogGolden(t *testing.T) {
	r, refresh, err := New(fullSources())
	if err != nil {
		t.Fatal(err)
	}
	refresh()
	var catalog []string
	for line := range strings.SplitSeq(string(r.Text()), "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			catalog = append(catalog, strings.TrimPrefix(line, "# TYPE "))
			continue
		}
		if line != "" && !strings.HasPrefix(line, "#") {
			catalog = append(catalog, strings.Fields(line)[0])
		}
	}
	want := strings.FieldsFunc(catalogGolden, func(r rune) bool { return r == '\n' })
	if runtime.GOOS == "linux" {
		want = append(want, "zedhub_process_max_files gauge", "zedhub_process_max_files", "zedhub_process_open_files gauge", "zedhub_process_open_files")
	}
	slices.Sort(catalog)
	slices.Sort(want)
	if !slices.Equal(catalog, want) {
		t.Fatalf("catalog changed:\n%s", strings.Join(catalog, "\n"))
	}
	if len(r.Text()) > 64<<10 || len(samples(t, r.Text())) > metrics.MaxSeries {
		t.Fatal("export budget exceeded")
	}
}

const catalogGolden = `zedhub_process_goroutines gauge
zedhub_process_goroutines
zedhub_process_heap_bytes gauge
zedhub_process_heap_bytes
zedhub_process_start_time_seconds gauge
zedhub_process_start_time_seconds
zedhub_relay_certificate_expiry_seconds gauge
zedhub_relay_certificate_expiry_seconds
zedhub_relay_connections_active gauge
zedhub_relay_connections_active
zedhub_relay_pairs_active gauge
zedhub_relay_pairs_active
zedhub_relay_state_fresh gauge
zedhub_relay_state_fresh
zedhub_relay_forwarded_bytes_total counter
zedhub_relay_forwarded_bytes_total{reason="received"}
zedhub_relay_forwarded_bytes_total{reason="sent"}
zedhub_relay_forwarded_frames_total counter
zedhub_relay_forwarded_frames_total{reason="received"}
zedhub_relay_forwarded_frames_total{reason="sent"}
zedhub_relay_dropped_frames_total counter
zedhub_relay_dropped_frames_total{reason="pair_queue_full"}
zedhub_relay_dropped_frames_total{reason="conn_queue_full"}
zedhub_relay_dropped_frames_total{reason="global_queue_full"}
zedhub_relay_dropped_frames_total{reason="dst_offline"}
zedhub_relay_dropped_frames_total{reason="pair_not_admitted"}
zedhub_relay_dropped_frames_total{reason="rate_node"}
zedhub_relay_dropped_frames_total{reason="rate_global"}
zedhub_relay_rejected_total counter
zedhub_relay_rejected_total{reason="tls"}
zedhub_relay_rejected_total{reason="version"}
zedhub_relay_rejected_total{reason="malformed"}
zedhub_relay_rejected_total{reason="oversized"}
zedhub_relay_rejected_total{reason="auth"}
zedhub_relay_rejected_total{reason="proof"}
zedhub_relay_rejected_total{reason="state_stale"}
zedhub_relay_rejected_total{reason="rate"}
zedhub_relay_rejected_total{reason="capacity"}
zedhub_relay_rejected_total{reason="timeout"}
zedhub_relay_pairs_closed_total counter
zedhub_relay_pairs_closed_total{reason="refused"}
zedhub_relay_pairs_closed_total{reason="expired"}
zedhub_relay_pairs_closed_total{reason="revoked"}
zedhub_relay_pairs_closed_total{reason="key_compromised"}
zedhub_relay_pairs_closed_total{reason="pair_limit"}
zedhub_relay_pairs_closed_total{reason="disconnect"}
zedhub_stun_requests_total counter
zedhub_stun_requests_total{reason="served"}
zedhub_stun_requests_total{reason="invalid_source"}
zedhub_stun_requests_total{reason="rate_limit_source"}
zedhub_stun_requests_total{reason="rate_limit_global"}
zedhub_stun_requests_total{reason="invalid_message"}
zedhub_stun_requests_total{reason="write_error"}
zedhub_stun_requests_total{reason="read_error"}
zedhub_stun_source_evictions_total counter
zedhub_stun_source_evictions_total
`

func TestEveryStatsFieldMapped(t *testing.T) {
	for _, isSTUN := range []bool{false, true} {
		var f forward.Stats
		var s stunserver.Stats
		v := reflect.ValueOf(&f).Elem()
		if isSTUN {
			v = reflect.ValueOf(&s).Elem()
		}
		for i := 0; i < v.NumField(); i++ {
			t.Run(v.Type().Field(i).Name, func(t *testing.T) {
				v.Set(reflect.Zero(v.Type()))
				r, refresh, err := New(Sources{Forward: func() forward.Stats { return f }, STUN: func() stunserver.Stats { return s }})
				if err != nil {
					t.Fatal(err)
				}
				v.Field(i).SetUint(47)
				refresh()
				want := sampleForField(t, v.Type().Field(i).Name, isSTUN)
				got := samples(t, r.Text())
				if got[want] != 47 {
					t.Fatalf("field not mapped to %s", want)
				}
				for name, value := range got {
					if !strings.HasPrefix(name, "zedhub_process_") && name != want && value != 0 {
						t.Fatalf("field also mapped to %s", name)
					}
				}
				v.Field(i).SetUint(3)
				refresh()
				value := samples(t, r.Text())[want]
				if strings.HasSuffix(want, "_active") {
					if value != 3 {
						t.Fatal("gauge did not decrease")
					}
				} else if value != 47 {
					t.Fatal("counter fell with an older snapshot")
				}
			})
		}
	}
}

func sampleForField(t *testing.T, field string, stun bool) string {
	t.Helper()
	if stun && field == "Evictions" {
		return "zedhub_stun_source_evictions_total"
	}
	if stun {
		return `zedhub_stun_requests_total{reason="` + snake(field) + `"}`
	}
	switch field {
	case "ConnectionsActive":
		return "zedhub_relay_connections_active"
	case "PairsActive":
		return "zedhub_relay_pairs_active"
	case "BytesForwardedRx":
		return `zedhub_relay_forwarded_bytes_total{reason="received"}`
	case "BytesForwardedTx":
		return `zedhub_relay_forwarded_bytes_total{reason="sent"}`
	case "FramesForwardedRx":
		return `zedhub_relay_forwarded_frames_total{reason="received"}`
	case "FramesForwardedTx":
		return `zedhub_relay_forwarded_frames_total{reason="sent"}`
	}
	for prefix, family := range map[string]string{"Dropped": "dropped_frames", "Rejected": "rejected", "PairClosed": "pairs_closed"} {
		if rest, ok := strings.CutPrefix(field, prefix); ok {
			return "zedhub_relay_" + family + `_total{reason="` + snake(rest) + `"}`
		}
	}
	t.Fatal("unknown stats field")
	return ""
}

func snake(s string) string {
	s = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`).ReplaceAllString(s, "${1}_${2}")
	s = regexp.MustCompile(`([a-z0-9])([A-Z])`).ReplaceAllString(s, "${1}_${2}")
	return strings.ToLower(s)
}

func TestOptionalSources(t *testing.T) {
	for mask := 0; mask < 16; mask++ {
		s := fullSources()
		if mask&1 == 0 {
			s.Forward = nil
		}
		if mask&2 == 0 {
			s.STUN = nil
		}
		if mask&4 == 0 {
			s.StateFresh = nil
		}
		if mask&8 == 0 {
			s.CertificateExpiry = nil
		}
		r, refresh, err := New(s)
		if err != nil {
			t.Fatal(err)
		}
		refresh()
		want := 3
		if runtime.GOOS == "linux" {
			want += 2
		}
		for bit, count := range map[int]int{1: 29, 2: 8, 4: 1, 8: 1} {
			if mask&bit != 0 {
				want += count
			}
		}
		if len(samples(t, r.Text())) != want {
			t.Fatal("source families missing or unexpected")
		}
		for name := range samples(t, r.Text()) {
			if strings.HasPrefix(name, "zedhub_process_") {
				continue
			}
			bit := 1
			if strings.HasPrefix(name, "zedhub_stun_") {
				bit = 2
			}
			if name == "zedhub_relay_state_fresh" {
				bit = 4
			}
			if name == "zedhub_relay_certificate_expiry_seconds" {
				bit = 8
			}
			if mask&bit == 0 {
				t.Fatal("absent source exported")
			}
		}
	}
}

func TestFreshnessExpiryAndConcurrentRefresh(t *testing.T) {
	fresh := true
	expiry := time.Unix(1900000000, 0)
	r, refresh, err := New(Sources{StateFresh: func() bool { return fresh }, CertificateExpiry: func() time.Time { return expiry }})
	if err != nil {
		t.Fatal(err)
	}
	refresh()
	if got := samples(t, r.Text()); got["zedhub_relay_state_fresh"] != 1 || got["zedhub_relay_certificate_expiry_seconds"] != float64(expiry.Unix()) {
		t.Fatal("health not sampled")
	}
	fresh = false
	expiry = expiry.Add(-time.Hour)
	refresh()
	if got := samples(t, r.Text()); got["zedhub_relay_state_fresh"] != 0 || got["zedhub_relay_certificate_expiry_seconds"] != float64(expiry.Unix()) {
		t.Fatal("health did not decrease")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				refresh()
				_ = r.Text()
			}
		})
	}
	wg.Wait()
}

// The document is the catalog that operators read, so it must name every metric.
func TestCatalogDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md")
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := New(fullSources())
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(r.Text())) {
		if f := strings.Fields(line); f[0] == "#" && f[1] == "TYPE" && !strings.Contains(string(doc), "`"+f[2]+"`") {
			t.Errorf("%s is not in the document", f[2])
		}
	}
}
