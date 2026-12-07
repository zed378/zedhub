package metrics

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
)

func registry(t *testing.T, cap int) *Registry {
	t.Helper()
	r, err := New(cap)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func register(t *testing.T, r *Registry, d Definition) {
	t.Helper()
	if err := r.Register(d); err != nil {
		t.Fatal(err)
	}
}

func TestTextExposition(t *testing.T) {
	r := registry(t, 4)
	register(t, r, Definition{Name: "zedhub_calls_total", Help: "Calls\\attempts\ncompleted", Kind: Counter, Labels: map[string][]string{"outcome": {"success", "failure"}, "component": {"zedhubd"}}})
	register(t, r, Definition{Name: "zedhub_live", Help: "Live", Kind: Gauge})
	if err := r.Add("zedhub_calls_total", Labels{"component": "zedhubd", "outcome": "success"}, 2); err != nil {
		t.Fatal(err)
	}
	if err := r.Set("zedhub_live", nil, -3.5); err != nil {
		t.Fatal(err)
	}
	want := "# HELP zedhub_calls_total Calls\\\\attempts\\ncompleted\n# TYPE zedhub_calls_total counter\nzedhub_calls_total{component=\"zedhubd\",outcome=\"failure\"} 0\nzedhub_calls_total{component=\"zedhubd\",outcome=\"success\"} 2\n# HELP zedhub_live Live\n# TYPE zedhub_live gauge\nzedhub_live -3.5\n"
	var b bytes.Buffer
	n, err := r.WriteTo(&b)
	if err != nil || n != int64(len(want)) || b.String() != want {
		t.Fatalf("n=%d err=%v text=%q", n, err, b.String())
	}
}

func TestAB05_CardinalityRefusalIsAtomic(t *testing.T) {
	r := registry(t, 2)
	d := Definition{Name: "zedhub_calls_total", Kind: Counter, Labels: map[string][]string{"outcome": {"success", "failure"}, "reason": {"none", "failure"}}}
	if err := r.Register(d); !errors.Is(err, ErrCardinality) {
		t.Fatalf("got %v", err)
	}
	d.Labels = map[string][]string{"outcome": {"success", "failure"}}
	register(t, r, d)
	if err := r.Register(Definition{Name: "zedhub_extra", Kind: Gauge}); !errors.Is(err, ErrCardinality) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(string(r.Text()), "zedhub_extra") {
		t.Fatal("refused registration leaked")
	}
	for _, cap := range []int{0, -1, MaxSeries + 1} {
		if _, err := New(cap); err == nil {
			t.Fatalf("accepted cap %d", cap)
		}
	}
}

func TestAB21_OnlyAllowlistedLabelsReachExposition(t *testing.T) {
	r := registry(t, 4)
	labels := map[string][]string{"reason": {"none", "failure"}}
	register(t, r, Definition{Name: "zedhub_calls_total", Kind: Counter, Labels: labels})
	labels["reason"][0] = "synthetic_canary"
	for _, l := range []Labels{{"reason": "synthetic_canary"}, {"node": "synthetic_canary"}, {}, {"reason": "none", "component": "zedhubd"}} {
		if err := r.Add("zedhub_calls_total", l, 1); err == nil || strings.Contains(err.Error(), "synthetic_canary") {
			t.Fatalf("unsafe result: %v", err)
		}
	}
	if err := r.Add("zedhub_calls_total", Labels{"reason": "none"}, 1); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(r.Text()), "synthetic_canary") {
		t.Fatal("unlisted value exported")
	}
	for _, d := range []Definition{
		{Name: "other_calls", Kind: Counter}, {Name: "zedhub_bad\nname", Kind: Counter},
		{Name: "zedhub_bad", Kind: Counter, Labels: map[string][]string{"node": {"id"}}},
		{Name: "zedhub_bad", Kind: Counter, Labels: map[string][]string{"component": {"other"}}},
		{Name: "zedhub_bad", Kind: Counter, Labels: map[string][]string{"outcome": {"other"}}},
		{Name: "zedhub_bad", Kind: Counter, Labels: map[string][]string{"reason": {}}},
		{Name: "zedhub_bad", Kind: Counter, Labels: map[string][]string{"reason": {"none", "none"}}},
		{Name: "zedhub_bad", Kind: Counter, Labels: map[string][]string{"reason": {"bad\"\nvalue"}}},
		{Name: "zedhub_bad", Kind: Kind("histogram")},
	} {
		if err := r.Register(d); err == nil {
			t.Fatalf("accepted invalid definition: %q", d.Name)
		}
	}
}

func TestInvalidUpdatesDoNotChangeSamples(t *testing.T) {
	r := registry(t, 2)
	register(t, r, Definition{Name: "zedhub_counter", Kind: Counter})
	register(t, r, Definition{Name: "zedhub_gauge", Kind: Gauge})
	if err := r.Register(Definition{Name: "zedhub_counter", Kind: Counter}); err == nil {
		t.Fatal("duplicate accepted")
	}
	for _, v := range []float64{-1, math.NaN(), math.Inf(1)} {
		if err := r.Add("zedhub_counter", nil, v); err == nil {
			t.Fatal("invalid increment accepted")
		}
	}
	if err := r.Set("zedhub_counter", nil, 1); err == nil {
		t.Fatal("counter set accepted")
	}
	if err := r.Add("zedhub_gauge", nil, 1); err == nil {
		t.Fatal("gauge increment accepted")
	}
	if err := r.Set("zedhub_gauge", nil, math.Inf(-1)); err == nil {
		t.Fatal("infinite gauge accepted")
	}
	if err := r.Add("zedhub_missing", nil, 1); err == nil {
		t.Fatal("unknown accepted")
	}
	if err := r.Add("zedhub_counter", nil, math.MaxFloat64); err != nil {
		t.Fatal(err)
	}
	before := string(r.Text())
	if err := r.Add("zedhub_counter", nil, math.MaxFloat64); err == nil {
		t.Fatal("overflow accepted")
	}
	if string(r.Text()) != before {
		t.Fatal("failed update mutated samples")
	}
}

func TestConcurrentUpdatesAndScrapes(t *testing.T) {
	r := registry(t, 1)
	register(t, r, Definition{Name: "zedhub_calls_total", Kind: Counter})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				if err := r.Add("zedhub_calls_total", nil, 1); err != nil {
					t.Error(err)
					return
				}
				_ = r.Text()
			}
		})
	}
	wg.Wait()
	if !strings.Contains(string(r.Text()), "zedhub_calls_total 8000\n") {
		t.Fatal(string(r.Text()))
	}
}

type blockingWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w blockingWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

func TestAB05_CollectorDoesNotHoldRegistryLock(t *testing.T) {
	r := registry(t, 1)
	register(t, r, Definition{Name: "zedhub_calls_total", Kind: Counter})
	w := blockingWriter{make(chan struct{}), make(chan struct{})}
	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := r.WriteTo(w); err != nil {
			t.Error(err)
		}
	})
	defer wg.Wait()
	defer close(w.release)
	<-w.entered
	if err := r.Add("zedhub_calls_total", nil, 1); err != nil {
		t.Fatal(err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("synthetic write failure") }
func TestWriteFailure(t *testing.T) {
	r := registry(t, 1)
	register(t, r, Definition{Name: "zedhub_live", Kind: Gauge})
	if _, err := r.WriteTo(failingWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}
