package agentmetrics

import (
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func newMetrics(t *testing.T) *Metrics {
	t.Helper()
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func samples(t *testing.T, text []byte) map[string]float64 {
	t.Helper()
	out := make(map[string]float64)
	for line := range strings.SplitSeq(string(text), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatal("invalid sample")
		}
		n, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := out[fields[0]]; exists {
			t.Fatal("duplicate sample")
		}
		out[fields[0]] = n
	}
	return out
}

func TestCatalogGolden(t *testing.T) {
	m := newMetrics(t)
	text := m.Text(Snapshot{})
	var got []string
	for line := range strings.SplitSeq(string(text), "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			got = append(got, strings.TrimPrefix(line, "# TYPE "))
		} else if line != "" && !strings.HasPrefix(line, "#") {
			got = append(got, strings.Fields(line)[0])
		}
	}
	want := strings.Split(strings.TrimSpace(catalogGolden), "\n")
	if runtime.GOOS == "linux" {
		want = append(want, "zedhub_process_max_files gauge", "zedhub_process_max_files", "zedhub_process_open_files gauge", "zedhub_process_open_files")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("catalog changed:\n%s", strings.Join(got, "\n"))
	}
	for name, value := range samples(t, text) {
		if strings.HasPrefix(name, "zedhub_agent_") && value != 0 {
			t.Fatal("agent series did not start at zero")
		}
		if strings.HasPrefix(name, "zedhub_process_") && value <= 0 {
			t.Fatal("process series was not refreshed")
		}
	}
}

const catalogGolden = `zedhub_agent_control_connected gauge
zedhub_agent_control_connected
zedhub_agent_gate_open gauge
zedhub_agent_gate_open
zedhub_agent_peers gauge
zedhub_agent_peers{reason="direct"}
zedhub_agent_peers{reason="relay"}
zedhub_agent_peers{reason="none"}
zedhub_agent_events_total counter
zedhub_agent_events_total{outcome="success"}
zedhub_agent_events_total{outcome="failure"}
zedhub_process_start_time_seconds gauge
zedhub_process_start_time_seconds
zedhub_process_goroutines gauge
zedhub_process_goroutines
zedhub_process_heap_bytes gauge
zedhub_process_heap_bytes
`

func TestSnapshotAndEventTotals(t *testing.T) {
	m := newMetrics(t)
	m.Event(false)
	m.Event(true)
	m.Event(false)
	for _, s := range []Snapshot{{Connected: true, GateOpen: true, Direct: 2, Relay: 3, None: 4}, {GateOpen: true, Relay: 1}, {}} {
		got := samples(t, m.Text(s))
		connected, gate := 0.0, 0.0
		if s.Connected {
			connected = 1
		}
		if s.GateOpen {
			gate = 1
		}
		for name, want := range map[string]float64{
			"zedhub_agent_control_connected":               connected,
			"zedhub_agent_gate_open":                       gate,
			`zedhub_agent_peers{reason="direct"}`:          float64(s.Direct),
			`zedhub_agent_peers{reason="relay"}`:           float64(s.Relay),
			`zedhub_agent_peers{reason="none"}`:            float64(s.None),
			`zedhub_agent_events_total{outcome="success"}`: 2,
			`zedhub_agent_events_total{outcome="failure"}`: 1,
		} {
			if got[name] != want {
				t.Errorf("%s = %g, want %g", name, got[name], want)
			}
		}
	}
}

func TestConcurrentEventAndTextDoNotMixSnapshots(t *testing.T) {
	m := newMetrics(t)
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			s := Snapshot{Connected: worker%2 == 0, GateOpen: worker%2 != 0, Direct: worker + 1, Relay: worker + 11, None: worker + 21}
			for range 50 {
				m.Event(worker%2 == 0)
				got := samples(t, m.Text(s))
				if got[`zedhub_agent_peers{reason="direct"}`] != float64(s.Direct) || got[`zedhub_agent_peers{reason="relay"}`] != float64(s.Relay) || got[`zedhub_agent_peers{reason="none"}`] != float64(s.None) || (got["zedhub_agent_control_connected"] == 1) != s.Connected || (got["zedhub_agent_gate_open"] == 1) != s.GateOpen {
					t.Error("concurrent scrape mixed snapshot values")
					return
				}
			}
		})
	}
	wg.Wait()
	got := samples(t, m.Text(Snapshot{}))
	if got[`zedhub_agent_events_total{outcome="success"}`] != 200 || got[`zedhub_agent_events_total{outcome="failure"}`] != 200 {
		t.Fatal("concurrent events lost or counted twice")
	}
}

func TestEventDoesNotWaitForTextOrAllocate(t *testing.T) {
	m := newMetrics(t)
	m.mu.Lock()
	defer m.mu.Unlock()
	if got := testing.AllocsPerRun(100, func() { m.Event(true); m.Event(false) }); got != 0 {
		t.Fatalf("event allocations = %g", got)
	}
}

func TestMaximumValuesStayWithinTextContract(t *testing.T) {
	m := newMetrics(t)
	m.success.Store(^uint64(0))
	m.failure.Store(^uint64(0))
	n := int(^uint(0) >> 1)
	text := m.Text(Snapshot{Connected: true, GateOpen: true, Direct: n, Relay: n, None: n})
	if len(text) > 64<<10 {
		t.Fatal("agent catalog exceeds text budget")
	}
	for _, b := range text {
		if b != '\n' && (b < 0x20 || b > 0x7e) {
			t.Fatal("agent text is not terminal-safe")
		}
	}
	before := string(text)
	_ = m.Text(Snapshot{})
	if string(text) != before {
		t.Fatal("text snapshot aliases registry storage")
	}
}

// The document is the catalog that operators read, so it must name every metric.
func TestCatalogDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(newMetrics(t).Text(Snapshot{}))) {
		if f := strings.Fields(line); f[0] == "#" && f[1] == "TYPE" && !strings.Contains(string(doc), "`"+f[2]+"`") {
			t.Errorf("%s is not in the document", f[2])
		}
	}
}
