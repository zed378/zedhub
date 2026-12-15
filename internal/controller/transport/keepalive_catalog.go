package transport

import (
	"sync"

	"github.com/zed378/zedhub/internal/obs/metrics"
)

// RegisterKeepaliveMetrics returns a concurrent updater for snapshots from one
// AdmissionController (P1-16). Discard the registry on error because registration
// can fail after the first family has been added.
func RegisterKeepaliveMetrics(r *metrics.Registry) (func(AdmissionSnapshot) error, error) {
	const sent = "zedhub_control_keepalive_sent_total"
	const skipped = "zedhub_control_keepalive_skipped_total"
	if err := r.Register(metrics.Definition{
		Name: sent,
		Kind: metrics.Counter,
		Help: "Keepalives sent successfully on opted-in control streams.",
	}); err != nil {
		return nil, err
	}
	if err := r.Register(metrics.Definition{
		Name:   skipped,
		Kind:   metrics.Counter,
		Help:   "Keepalives skipped because the subscriber queue was full.",
		Labels: map[string][]string{"reason": {"queue_full"}},
	}); err != nil {
		return nil, err
	}

	var mu sync.Mutex
	var lastSent, lastSkipped uint64
	queueFull := metrics.Labels{"reason": "queue_full"}
	return func(s AdmissionSnapshot) error {
		mu.Lock()
		defer mu.Unlock()
		if s.KeepaliveSent > lastSent {
			if err := r.Add(sent, nil, float64(s.KeepaliveSent-lastSent)); err != nil {
				return err
			}
			lastSent = s.KeepaliveSent
		}
		if s.KeepaliveSkipped > lastSkipped {
			if err := r.Add(skipped, queueFull, float64(s.KeepaliveSkipped-lastSkipped)); err != nil {
				return err
			}
			lastSkipped = s.KeepaliveSkipped
		}
		return nil
	}, nil
}
