package metrics

import (
	runtimemetrics "runtime/metrics"
	"sync"
	"time"
)

var processStart = float64(time.Now().UnixNano()) / 1e9

// RegisterProcess shares one process start time across registries (ADR-221).
func RegisterProcess(r *Registry) (refresh func(), err error) {
	for _, d := range []Definition{
		{Name: "zedhub_process_start_time_seconds", Help: "Process start time in Unix seconds.", Kind: Gauge},
		{Name: "zedhub_process_goroutines", Help: "Current goroutines.", Kind: Gauge},
		{Name: "zedhub_process_heap_bytes", Help: "Heap object bytes in use.", Kind: Gauge},
	} {
		if err := r.Register(d); err != nil {
			return nil, err
		}
	}
	files, err := registerProcessFiles(r)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	samples := []runtimemetrics.Sample{{Name: "/sched/goroutines:goroutines"}, {Name: "/memory/classes/heap/objects:bytes"}}
	refresh = func() {
		mu.Lock()
		defer mu.Unlock()
		runtimemetrics.Read(samples)
		_ = r.Set("zedhub_process_start_time_seconds", nil, processStart)
		_ = r.Set("zedhub_process_goroutines", nil, float64(samples[0].Value.Uint64()))
		_ = r.Set("zedhub_process_heap_bytes", nil, float64(samples[1].Value.Uint64()))
		files()
	}
	refresh()
	return refresh, nil
}
