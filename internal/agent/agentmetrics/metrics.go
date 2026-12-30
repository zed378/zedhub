// Package agentmetrics exports aggregate agent state without identities (ADR-221, AB-21).
package agentmetrics

import (
	"sync"
	"sync/atomic"

	"github.com/zed378/zedhub/internal/obs/metrics"
)

type Snapshot struct {
	Connected bool
	GateOpen  bool
	Direct    int
	Relay     int
	None      int
}

type Metrics struct {
	mu      sync.Mutex
	reg     *metrics.Registry
	process func()
	success atomic.Uint64
	failure atomic.Uint64
}

func New() (*Metrics, error) {
	r, err := metrics.New(metrics.MaxSeries)
	if err != nil {
		return nil, err
	}
	process, err := metrics.RegisterProcess(r)
	if err != nil {
		return nil, err
	}
	for _, d := range []metrics.Definition{
		{Name: "zedhub_agent_control_connected", Help: "Control stream is connected.", Kind: metrics.Gauge},
		{Name: "zedhub_agent_gate_open", Help: "Packet filter admits traffic.", Kind: metrics.Gauge},
		{Name: "zedhub_agent_peers", Help: "Peers by current path.", Kind: metrics.Gauge, Labels: map[string][]string{"reason": {"direct", "relay", "none"}}},
		{Name: "zedhub_agent_events_total", Help: "Agent event lines by outcome.", Kind: metrics.Counter, Labels: map[string][]string{"outcome": {"success", "failure"}}},
	} {
		if err := r.Register(d); err != nil {
			return nil, err
		}
	}
	return &Metrics{reg: r, process: process}, nil
}

// Event never waits for a scrape or allocates on the logging path (ADR-221).
func (m *Metrics) Event(failed bool) {
	if failed {
		m.failure.Add(1)
	} else {
		m.success.Add(1)
	}
}

// Text holds one lock through projection and rendering so concurrent snapshots cannot mix.
func (m *Metrics) Text(s Snapshot) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.process()
	connected, gate := 0.0, 0.0
	if s.Connected {
		connected = 1
	}
	if s.GateOpen {
		gate = 1
	}
	_ = m.reg.Set("zedhub_agent_control_connected", nil, connected)
	_ = m.reg.Set("zedhub_agent_gate_open", nil, gate)
	_ = m.reg.Set("zedhub_agent_peers", metrics.Labels{"reason": "direct"}, float64(s.Direct))
	_ = m.reg.Set("zedhub_agent_peers", metrics.Labels{"reason": "relay"}, float64(s.Relay))
	_ = m.reg.Set("zedhub_agent_peers", metrics.Labels{"reason": "none"}, float64(s.None))
	_ = m.reg.SetTotal("zedhub_agent_events_total", metrics.Labels{"outcome": "success"}, m.success.Load())
	_ = m.reg.SetTotal("zedhub_agent_events_total", metrics.Labels{"outcome": "failure"}, m.failure.Load())
	return m.reg.Text()
}
