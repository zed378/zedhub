package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// ADR-126 initial targets at Q-02 small scale (5 networks, 50 nodes/network).
	TargetFanoutMax             = 5 * time.Second
	TargetControllerRSSMaxBytes = int64(256 * 1024 * 1024)
	FanoutTimeout               = 30 * time.Second
	MinFanoutChanges            = 20

	TargetMet     = "target met"
	TargetMissed  = "target missed"
	TargetMissing = "measurement missing"

	maxProcStatusBytes = 64 << 10
	bytesPerKiB        = int64(1024)
	bytesPerMiB        = float64(1024 * 1024)
)

var (
	errProcStatusInvalid = errors.New("invalid proc status")
	errProcPIDInvalid    = errors.New("invalid controller pid")
)

// ProcMemory holds controller resident memory readings from /proc/<pid>/status.
type ProcMemory struct {
	VmRSSBytes int64
	VmHWMBytes int64
	HasRSS     bool
	HasHWM     bool
}

// Complete reports whether both VmRSS and VmHWM were parsed.
func (m ProcMemory) Complete() bool {
	return m.HasRSS && m.HasHWM
}

// ParseProcStatus extracts VmRSS and VmHWM (kB) from a Linux /proc/<pid>/status stream.
func ParseProcStatus(r io.Reader) (ProcMemory, error) {
	if r == nil {
		return ProcMemory{}, errProcStatusInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxProcStatusBytes+1))
	if err != nil || len(raw) > maxProcStatusBytes {
		return ProcMemory{}, errProcStatusInvalid
	}
	var mem ProcMemory
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			v, err := parseProcKiB(strings.TrimSpace(strings.TrimPrefix(line, "VmRSS:")))
			if err != nil {
				return ProcMemory{}, err
			}
			mem.VmRSSBytes = v
			mem.HasRSS = true
		case strings.HasPrefix(line, "VmHWM:"):
			v, err := parseProcKiB(strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:")))
			if err != nil {
				return ProcMemory{}, err
			}
			mem.VmHWMBytes = v
			mem.HasHWM = true
		}
	}
	if scanner.Err() != nil || !mem.Complete() {
		return ProcMemory{}, errProcStatusInvalid
	}
	return mem, nil
}

func parseProcKiB(field string) (int64, error) {
	parts := strings.Fields(field)
	if len(parts) != 2 || parts[1] != "kB" {
		return 0, errProcStatusInvalid
	}
	kib, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || kib < 0 || kib > math.MaxInt64/bytesPerKiB {
		return 0, errProcStatusInvalid
	}
	return kib * bytesPerKiB, nil
}

// ReadProcMemory reads VmRSS and VmHWM for pid from /proc/<pid>/status.
func ReadProcMemory(pid int) (ProcMemory, error) {
	if pid <= 0 {
		return ProcMemory{}, errProcPIDInvalid
	}
	path := fmt.Sprintf("/proc/%d/status", pid)
	// #nosec G304 -- pid is validated positive and path is fixed to /proc/<pid>/status.
	f, err := os.Open(path)
	if err != nil {
		return ProcMemory{}, errProcStatusInvalid
	}
	defer func() { _ = f.Close() }()
	return ParseProcStatus(f)
}

// FanoutSample records one policy or membership change fan-out observation.
type FanoutSample struct {
	FromReturn    time.Duration
	FromStart     time.Duration
	ExpectedNodes int
	ReceivedNodes int
	MissingNodes  int
}

// LatencySummary summarizes a non-empty duration sample set using nearest-rank percentiles.
type LatencySummary struct {
	Count int
	P50   time.Duration
	P95   time.Duration
	Max   time.Duration
}

// SummarizeDurations computes nearest-rank p50, p95, and max without mutating samples.
func SummarizeDurations(samples []time.Duration) (LatencySummary, bool) {
	if len(samples) == 0 {
		return LatencySummary{}, false
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	return LatencySummary{
		Count: len(sorted),
		P50:   nearestRank(sorted, 50),
		P95:   nearestRank(sorted, 95),
		Max:   sorted[len(sorted)-1],
	}, true
}

func nearestRank(sorted []time.Duration, pct int) time.Duration {
	idx := (len(sorted)*pct + 99) / 100
	if idx < 1 {
		idx = 1
	}
	if idx > len(sorted) {
		idx = len(sorted)
	}
	return sorted[idx-1]
}

// Report holds sanitized ctlload observations and ADR-126 target comparisons (AB-21).
type Report struct {
	Networks              int
	NodesPerNetwork       int
	TotalNodes            int
	EnrollElapsed         time.Duration
	InitialConnectElapsed time.Duration
	ReconnectElapsed      time.Duration
	EnrollRefusals        int64
	EnrollRetries         int64
	ConnectRefusals       int64
	ConnectRetries        int64
	ReconnectRefusals     int64
	ReconnectRetries      int64
	Changes               []FanoutSample
	MemAfterEnroll        ProcMemory
	MemAfterChanges       ProcMemory
	MemAfterStorm         ProcMemory
	HasEnroll             bool
	HasInitialConnect     bool
	HasReconnect          bool
	HasMemAfterEnroll     bool
	HasMemAfterChanges    bool
	HasMemAfterStorm      bool
	FanoutTarget          string
	MemoryTarget          string
	OverallTarget         string
}

// EvaluateReport classifies fan-out and controller RSS against ADR-126 targets.
// Returns 0 when all required measurements exist (whether met or missed), or 1
// when any required measurement is missing.
func EvaluateReport(r *Report) int {
	missing := !r.HasEnroll || !r.HasInitialConnect || !r.HasReconnect

	if len(r.Changes) < MinFanoutChanges {
		r.FanoutTarget = TargetMissing
		missing = true
	} else {
		ok := true
		for _, ch := range r.Changes {
			if ch.ExpectedNodes <= 0 || ch.MissingNodes > 0 || ch.ReceivedNodes != ch.ExpectedNodes || ch.FromReturn > TargetFanoutMax {
				ok = false
				break
			}
		}
		if ok {
			r.FanoutTarget = TargetMet
		} else {
			r.FanoutTarget = TargetMissed
		}
	}

	memComplete := r.HasMemAfterEnroll && r.MemAfterEnroll.Complete() &&
		r.HasMemAfterChanges && r.MemAfterChanges.Complete() &&
		r.HasMemAfterStorm && r.MemAfterStorm.Complete()
	if !memComplete {
		r.MemoryTarget = TargetMissing
		missing = true
	} else {
		maxRSS := max(r.MemAfterEnroll.VmRSSBytes, r.MemAfterChanges.VmRSSBytes, r.MemAfterStorm.VmRSSBytes)
		if maxRSS <= TargetControllerRSSMaxBytes {
			r.MemoryTarget = TargetMet
		} else {
			r.MemoryTarget = TargetMissed
		}
	}

	if missing {
		r.OverallTarget = TargetMissing
		return 1
	}
	if r.FanoutTarget == TargetMet && r.MemoryTarget == TargetMet {
		r.OverallTarget = TargetMet
	} else {
		r.OverallTarget = TargetMissed
	}
	return 0
}

// FormatReport renders a deterministic, identifier-free summary (AB-21).
func FormatReport(r Report) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "networks=%d nodes_per_network=%d total_nodes=%d\n", r.Networks, r.NodesPerNetwork, r.TotalNodes)
	if r.HasEnroll {
		_, _ = fmt.Fprintf(&b, "enroll_ms=%d enroll_refusals=%d enroll_retries=%d\n",
			r.EnrollElapsed.Milliseconds(), r.EnrollRefusals, r.EnrollRetries)
	} else {
		_, _ = fmt.Fprintln(&b, "enroll_ms=missing")
	}
	if r.HasInitialConnect {
		_, _ = fmt.Fprintf(&b, "initial_connect_ms=%d connect_refusals=%d connect_retries=%d\n",
			r.InitialConnectElapsed.Milliseconds(), r.ConnectRefusals, r.ConnectRetries)
	} else {
		_, _ = fmt.Fprintln(&b, "initial_connect_ms=missing")
	}
	if r.HasReconnect {
		_, _ = fmt.Fprintf(&b, "reconnect_storm_ms=%d reconnect_refusals=%d reconnect_retries=%d\n",
			r.ReconnectElapsed.Milliseconds(), r.ReconnectRefusals, r.ReconnectRetries)
	} else {
		_, _ = fmt.Fprintln(&b, "reconnect_storm_ms=missing")
	}

	fromReturn := make([]time.Duration, 0, len(r.Changes))
	fromStart := make([]time.Duration, 0, len(r.Changes))
	missingTotal := 0
	for i, ch := range r.Changes {
		fromReturn = append(fromReturn, ch.FromReturn)
		fromStart = append(fromStart, ch.FromStart)
		missingTotal += ch.MissingNodes
		_, _ = fmt.Fprintf(&b, "change=%d expected=%d received=%d missing=%d from_commit_ms=%d from_start_ms=%d\n",
			i+1, ch.ExpectedNodes, ch.ReceivedNodes, ch.MissingNodes, ch.FromReturn.Milliseconds(), ch.FromStart.Milliseconds())
	}
	_, _ = fmt.Fprintf(&b, "changes_count=%d fanout_timeout_ms=%d fanout_missing_nodes=%d\n",
		len(r.Changes), FanoutTimeout.Milliseconds(), missingTotal)
	if s, ok := SummarizeDurations(fromReturn); ok {
		_, _ = fmt.Fprintf(&b, "fanout_from_commit_p50_ms=%d fanout_from_commit_p95_ms=%d fanout_from_commit_max_ms=%d\n",
			s.P50.Milliseconds(), s.P95.Milliseconds(), s.Max.Milliseconds())
	}
	if s, ok := SummarizeDurations(fromStart); ok {
		_, _ = fmt.Fprintf(&b, "fanout_from_start_p50_ms=%d fanout_from_start_p95_ms=%d fanout_from_start_max_ms=%d\n",
			s.P50.Milliseconds(), s.P95.Milliseconds(), s.Max.Milliseconds())
	}

	writeProcMem(&b, "after_enroll", r.MemAfterEnroll, r.HasMemAfterEnroll)
	writeProcMem(&b, "after_changes", r.MemAfterChanges, r.HasMemAfterChanges)
	writeProcMem(&b, "after_storm", r.MemAfterStorm, r.HasMemAfterStorm)

	_, _ = fmt.Fprintf(&b, "fanout_target_limit_ms=%d controller_rss_target_mib=256\n", TargetFanoutMax.Milliseconds())
	_, _ = fmt.Fprintf(&b, "fanout_target=%s\n", r.FanoutTarget)
	_, _ = fmt.Fprintf(&b, "controller_memory_target=%s\n", r.MemoryTarget)
	_, _ = fmt.Fprintf(&b, "overall_target=%s\n", r.OverallTarget)
	return b.String()
}

func writeProcMem(b *strings.Builder, label string, m ProcMemory, ok bool) {
	if !ok || !m.Complete() {
		_, _ = fmt.Fprintf(b, "vmrss_%s_kib=missing vmhwm_%s_kib=missing\n", label, label)
		return
	}
	_, _ = fmt.Fprintf(b, "vmrss_%s_kib=%d vmrss_%s_mib=%.2f vmhwm_%s_kib=%d vmhwm_%s_mib=%.2f\n",
		label, m.VmRSSBytes/bytesPerKiB,
		label, float64(m.VmRSSBytes)/bytesPerMiB,
		label, m.VmHWMBytes/bytesPerKiB,
		label, float64(m.VmHWMBytes)/bytesPerMiB,
	)
}
