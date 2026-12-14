package metrics

import (
	"bytes"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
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
	if err := r.Add("zedhub_counter", nil, 3); err != nil {
		t.Fatal(err)
	}
	if err := r.Set("zedhub_gauge", nil, -3.5); err != nil {
		t.Fatal(err)
	}
	// AB-05/AB-21: every refusal must preserve existing samples, including
	// nonzero values that would reveal an accidental reset on the error path.
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"negative increment", func() error { return r.Add("zedhub_counter", nil, -1) }},
		{"NaN increment", func() error { return r.Add("zedhub_counter", nil, math.NaN()) }},
		{"infinite increment", func() error { return r.Add("zedhub_counter", nil, math.Inf(1)) }},
		{"counter set", func() error { return r.Set("zedhub_counter", nil, 1) }},
		{"gauge increment", func() error { return r.Add("zedhub_gauge", nil, 1) }},
		{"infinite gauge", func() error { return r.Set("zedhub_gauge", nil, math.Inf(-1)) }},
		{"NaN gauge", func() error { return r.Set("zedhub_gauge", nil, math.NaN()) }},
		{"unknown metric", func() error { return r.Add("zedhub_missing", nil, 1) }},
		{"unlisted label", func() error { return r.Add("zedhub_counter", Labels{"reason": "none"}, 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := r.Text()
			if err := tc.run(); err == nil {
				t.Fatal("invalid update accepted")
			}
			if !bytes.Equal(r.Text(), before) {
				t.Fatal("rejected update mutated samples")
			}
		})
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
	// AB-05: bound both waits so a lock regression fails locally and cleanup
	// releases the collector before joining every worker, including on failure.
	select {
	case <-w.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("collector did not enter writer")
	}
	updated := make(chan error, 1)
	wg.Go(func() { updated <- r.Add("zedhub_calls_total", nil, 1) })
	select {
	case err := <-updated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("collector blocked registry update")
	}
}

type partialWriter struct {
	buf bytes.Buffer
	err error
}

func (w *partialWriter) Write(p []byte) (int, error) {
	n, _ := w.buf.Write(p[:min(7, len(p))])
	return n, w.err
}

func TestWriteToPartialFailure(t *testing.T) {
	r := registry(t, 1)
	register(t, r, Definition{Name: "zedhub_live", Kind: Gauge})
	if err := r.Set("zedhub_live", nil, 42); err != nil {
		t.Fatal(err)
	}
	want := r.Text()
	for _, cause := range []error{nil, syscall.ENOSPC, syscall.EINTR, syscall.EACCES} {
		w := &partialWriter{err: cause}
		wantErr := cause
		if cause == nil {
			wantErr = io.ErrShortWrite
		}
		n, err := r.WriteTo(w)
		if n != 7 || !errors.Is(err, wantErr) || !bytes.Equal(w.buf.Bytes(), want[:7]) {
			t.Fatalf("write with %v returned (%d, %v), wrote %q", cause, n, err, w.buf.Bytes())
		}
		var retry bytes.Buffer
		if n, err := r.WriteTo(&retry); err != nil || n != int64(len(want)) || !bytes.Equal(retry.Bytes(), want) {
			t.Fatalf("retry after %v returned (%d, %v), wrote %q", cause, n, err, retry.Bytes())
		}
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

func TestNilRegistryAndWriterAndNegativeZero(t *testing.T) {
	var nilReg *Registry
	if err := nilReg.Register(Definition{Name: "zedhub_live", Kind: Gauge}); !errors.Is(err, ErrDefinition) {
		t.Fatalf("nil Register err = %v, want ErrDefinition", err)
	}
	if err := nilReg.Add("zedhub_calls_total", nil, 1); !errors.Is(err, ErrUpdate) {
		t.Fatalf("nil Add err = %v, want ErrUpdate", err)
	}
	if err := nilReg.Set("zedhub_live", nil, 1); !errors.Is(err, ErrUpdate) {
		t.Fatalf("nil Set err = %v, want ErrUpdate", err)
	}
	if got := nilReg.Text(); len(got) != 0 {
		t.Fatalf("nil Text = %q, want empty", got)
	}
	var buf bytes.Buffer
	if n, err := nilReg.WriteTo(&buf); err != nil || n != 0 {
		t.Fatalf("nil WriteTo = (%d, %v), want (0, nil)", n, err)
	}

	r := registry(t, 1)
	register(t, r, Definition{Name: "zedhub_live", Kind: Gauge})
	if _, err := r.WriteTo(nil); !errors.Is(err, ErrUpdate) {
		t.Fatalf("WriteTo(nil) err = %v, want ErrUpdate", err)
	}
	if err := r.Set("zedhub_live", nil, math.Copysign(0, -1)); err != nil {
		t.Fatalf("Set(-0) err = %v", err)
	}
	if got := string(r.Text()); strings.Contains(got, "-0") {
		t.Fatalf("Text emitted negative zero: %q", got)
	}
}
