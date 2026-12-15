package transport

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/obs/metrics"
)

func newKeepaliveCatalog(t *testing.T) (*metrics.Registry, func(AdmissionSnapshot) error) {
	t.Helper()
	r, err := metrics.New(96)
	if err != nil {
		t.Fatal(err)
	}
	update, err := RegisterKeepaliveMetrics(r)
	if err != nil {
		t.Fatal(err)
	}
	return r, update
}

func checkKeepaliveSamples(t *testing.T, r *metrics.Registry, sent, skipped int) {
	t.Helper()
	var samples []string
	for line := range strings.Lines(string(r.Text())) {
		if !strings.HasPrefix(line, "#") {
			samples = append(samples, line)
		}
	}
	if len(samples) != 2 || samples[0] != fmt.Sprintf("zedhub_control_keepalive_sent_total %d\n", sent) ||
		samples[1] != fmt.Sprintf("zedhub_control_keepalive_skipped_total{reason=\"queue_full\"} %d\n", skipped) {
		t.Fatalf("unexpected keepalive series %q, want sent=%d skipped=%d", samples, sent, skipped)
	}
}

func TestAB21_KeepaliveCatalogLabels(t *testing.T) {
	r, update := newKeepaliveCatalog(t)
	const sent = "zedhub_control_keepalive_sent_total"
	const skipped = "zedhub_control_keepalive_skipped_total"
	canaries := []string{"node-canary-561", "192.0.2.56", "key-canary-561"}
	for _, name := range []string{sent, skipped} {
		for _, labels := range []metrics.Labels{
			{"component": "zedhub-controller"}, {"outcome": "success"}, {"reason": "queue_overflow"},
			{"reason": canaries[0]}, {"reason": canaries[1]}, {"reason": canaries[2]},
			{"reason": "queue_full", "node": canaries[0]}, {canaries[2]: "queue_full"},
		} {
			if err := r.Add(name, labels, 1); !errors.Is(err, metrics.ErrLabels) {
				t.Fatalf("%s accepted invalid labels or returned unexpected error: %v", name, err)
			}
		}
	}
	if err := r.Add(sent, metrics.Labels{"reason": "queue_full"}, 1); !errors.Is(err, metrics.ErrLabels) {
		t.Fatalf("labelled sent update: %v", err)
	}
	if err := r.Add(skipped, nil, 1); !errors.Is(err, metrics.ErrLabels) {
		t.Fatalf("unlabelled skipped update: %v", err)
	}
	if err := update(AdmissionSnapshot{KeepaliveSent: 3, KeepaliveSkipped: 1}); err != nil {
		t.Fatal(err)
	}
	text := string(r.Text())
	for _, canary := range canaries {
		if strings.Contains(text, canary) {
			t.Fatal("canary leaked in metrics text")
		}
	}
	checkKeepaliveSamples(t, r, 3, 1)
}

func TestAB05_KeepaliveCatalogBoundedConcurrentUpdates(t *testing.T) {
	r, update := newKeepaliveCatalog(t)
	checkKeepaliveSamples(t, r, 0, 0)
	adm := NewAdmissionController(nil)
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 512 {
				adm.recordKeepaliveSent()
				if i%2 == 0 {
					adm.recordKeepaliveSkipped()
				}
				s := adm.Snapshot()
				for range 2 {
					if err := update(s); err != nil {
						t.Error(err)
						return
					}
				}
				labels := metrics.Labels{"reason": fmt.Sprintf("node-%d-%d", worker, i)}
				if err := r.Add("zedhub_control_keepalive_skipped_total", labels, 1); !errors.Is(err, metrics.ErrLabels) {
					t.Errorf("unexpected reason result: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	checkKeepaliveSamples(t, r, 4096, 2048)
	if err := update(AdmissionSnapshot{KeepaliveSent: 1, KeepaliveSkipped: 1}); err != nil {
		t.Fatal(err)
	}
	adm.recordKeepaliveSkipped()
	if err := update(adm.Snapshot()); err != nil {
		t.Fatal(err)
	}
	checkKeepaliveSamples(t, r, 4096, 2049)
}
