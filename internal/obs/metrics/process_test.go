package metrics

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func processValues(t *testing.T, r *Registry) map[string]float64 {
	t.Helper()
	out := make(map[string]float64)
	for line := range strings.SplitSeq(string(r.Text()), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatal("invalid process sample")
		}
		n, err := strconv.ParseFloat(parts[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		out[parts[0]] = n
	}
	return out
}

func TestRegisterProcess(t *testing.T) {
	r := registry(t, MaxSeries)
	refresh, err := RegisterProcess(r)
	if err != nil {
		t.Fatal(err)
	}
	refresh()
	before := processValues(t, r)
	start := before["zedhub_process_start_time_seconds"]
	if start <= 0 || start > float64(time.Now().Unix()+1) {
		t.Fatal("invalid process start")
	}
	if before["zedhub_process_goroutines"] < 1 || before["zedhub_process_heap_bytes"] < 1 {
		t.Fatal("runtime metrics not sampled")
	}
	if runtime.GOOS == "linux" {
		if len(before) != 5 {
			t.Fatal("missing Linux process families")
		}
	} else if len(before) != 3 {
		t.Fatal("platform-only families exported")
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { <-stop })
	}
	defer wg.Wait()
	defer close(stop)
	refresh()
	after := processValues(t, r)
	// ADR-221: unrelated workers can exit between these two samples.
	if after["zedhub_process_goroutines"] < 13 {
		t.Fatal("blocked goroutines not sampled")
	}
	if after["zedhub_process_start_time_seconds"] != start {
		t.Fatal("start changed on refresh")
	}
	r2 := registry(t, MaxSeries)
	f2, err := RegisterProcess(r2)
	if err != nil {
		t.Fatal(err)
	}
	f2()
	if processValues(t, r2)["zedhub_process_start_time_seconds"] != start {
		t.Fatal("start belongs to registration, not process")
	}
}

func TestRegisterProcessErrors(t *testing.T) {
	if f, err := RegisterProcess(nil); f != nil || !errors.Is(err, ErrDefinition) {
		t.Fatal("nil registry accepted")
	}
	r := registry(t, 1)
	if f, err := RegisterProcess(r); f != nil || !errors.Is(err, ErrCardinality) {
		t.Fatal("cardinality error lost")
	}
	r = registry(t, MaxSeries)
	if _, err := RegisterProcess(r); err != nil {
		t.Fatal(err)
	}
	if f, err := RegisterProcess(r); f != nil || !errors.Is(err, ErrDefinition) {
		t.Fatal("duplicate registration accepted")
	}
}

func TestProcessConcurrentRefresh(t *testing.T) {
	r := registry(t, MaxSeries)
	refresh, err := RegisterProcess(r)
	if err != nil {
		t.Fatal(err)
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
