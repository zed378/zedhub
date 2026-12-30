//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/agent/agentmetrics"
	"github.com/zed378/zedhub/internal/agent/install"
)

func metricValues(t *testing.T, text string) map[string]float64 {
	t.Helper()
	values := make(map[string]float64)
	for line := range strings.SplitSeq(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatal("invalid metrics sample")
		}
		n, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		values[fields[0]] = n
	}
	return values
}

func TestEventMetricsCountEachSharedSinkLineOnce(t *testing.T) {
	var out bytes.Buffer
	e := NewEventLogger(&out)
	if NewEventLogger(e) != e {
		t.Fatal("shared event sink was replaced")
	}
	e.Startup("config", nil)
	e.Apply(errors.New("SYNTHETIC_PRIVATE_ERROR"))
	e.ControlAttempt(errors.New("SYNTHETIC_PRIVATE_ERROR"))
	e.Gate(install.Status{}, "startup")
	e.Gate(install.Status{}, "startup")
	e.logger.Warn("fixed event without outcome")
	got := metricValues(t, string(e.metrics.Text(agentmetrics.Snapshot{})))
	if got[`zedhub_agent_events_total{outcome="success"}`] != 3 || got[`zedhub_agent_events_total{outcome="failure"}`] != 2 {
		t.Fatal("event lines were lost, counted twice or misclassified")
	}
	if strings.Count(out.String(), "\n") != 5 || strings.Contains(out.String(), "SYNTHETIC_PRIVATE_ERROR") {
		t.Fatal("counting changed the event output")
	}
}

func TestConcurrentEventMetrics(t *testing.T) {
	e := NewEventLogger(io.Discard)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				e.Apply(nil)
				e.Apply(errors.New("SYNTHETIC_PRIVATE_ERROR"))
				_ = e.metrics.Text(agentmetrics.Snapshot{})
			}
		})
	}
	wg.Wait()
	got := metricValues(t, string(e.metrics.Text(agentmetrics.Snapshot{})))
	if got[`zedhub_agent_events_total{outcome="success"}`] != 400 || got[`zedhub_agent_events_total{outcome="failure"}`] != 400 {
		t.Fatal("concurrent event totals differ from lines")
	}
}
