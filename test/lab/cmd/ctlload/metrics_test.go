package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

func TestParseProcStatus_ValidAndMissingFields(t *testing.T) {
	raw := "Name:\tzedhub-controll\nVmPeak:\t  123456 kB\nVmHWM:\t   65536 kB\nVmRSS:\t   49152 kB\nThreads:\t8\n"
	got, err := ParseProcStatus(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseProcStatus failed: %v", err)
	}
	if !got.Complete() {
		t.Fatalf("expected Complete memory reading, got %+v", got)
	}
	if got.VmRSSBytes != 49152*1024 {
		t.Fatalf("VmRSSBytes = %d, want %d", got.VmRSSBytes, 49152*1024)
	}
	if got.VmHWMBytes != 65536*1024 {
		t.Fatalf("VmHWMBytes = %d, want %d", got.VmHWMBytes, 65536*1024)
	}

	missing := "Name:\tzedhub-controll\nVmRSS:\t   1024 kB\n"
	if _, err := ParseProcStatus(strings.NewReader(missing)); err == nil {
		t.Fatal("expected error when VmHWM is missing")
	}

	badUnit := "VmRSS:\t1024 MB\nVmHWM:\t2048 MB\n"
	if _, err := ParseProcStatus(strings.NewReader(badUnit)); err == nil {
		t.Fatal("expected error for unexpected memory unit")
	}
}

func TestSummarizeDurations(t *testing.T) {
	if _, ok := SummarizeDurations(nil); ok {
		t.Fatal("expected ok=false for empty samples")
	}
	samples := make([]time.Duration, 0, 20)
	for i := 20; i >= 1; i-- {
		samples = append(samples, time.Duration(i)*100*time.Millisecond)
	}
	summary, ok := SummarizeDurations(samples)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if summary.Count != 20 {
		t.Fatalf("Count = %d, want 20", summary.Count)
	}
	if summary.P50 != 1000*time.Millisecond {
		t.Fatalf("P50 = %v, want 1s", summary.P50)
	}
	if summary.P95 != 1900*time.Millisecond {
		t.Fatalf("P95 = %v, want 1.9s", summary.P95)
	}
	if summary.Max != 2000*time.Millisecond {
		t.Fatalf("Max = %v, want 2s", summary.Max)
	}
}

func fullTestReport() Report {
	changes := make([]FanoutSample, 20)
	for i := range changes {
		changes[i] = FanoutSample{
			FromReturn:    time.Duration(i+1) * 100 * time.Millisecond,
			FromStart:     time.Duration(i+1)*100*time.Millisecond + 20*time.Millisecond,
			ExpectedNodes: 250,
			ReceivedNodes: 250,
		}
	}
	mem := ProcMemory{VmRSSBytes: 128 << 20, VmHWMBytes: 300 << 20, HasRSS: true, HasHWM: true}
	return Report{
		Networks:              5,
		NodesPerNetwork:       50,
		TotalNodes:            250,
		EnrollElapsed:         4 * time.Second,
		InitialConnectElapsed: 5 * time.Second,
		ReconnectElapsed:      6 * time.Second,
		Changes:               changes,
		MemAfterEnroll:        mem,
		MemAfterChanges:       mem,
		MemAfterStorm:         mem,
		HasEnroll:             true,
		HasInitialConnect:     true,
		HasReconnect:          true,
		HasMemAfterEnroll:     true,
		HasMemAfterChanges:    true,
		HasMemAfterStorm:      true,
	}
}

func TestEvaluateReport_MetMissedAndMissing(t *testing.T) {
	// ADR-126: VmHWM above 256 MiB is an observation only, not an invented limit.
	met := fullTestReport()
	if code := EvaluateReport(&met); code != 0 {
		t.Fatalf("met exit = %d, want 0", code)
	}
	if met.FanoutTarget != TargetMet || met.MemoryTarget != TargetMet || met.OverallTarget != TargetMet {
		t.Fatalf("unexpected target statuses: fanout=%q mem=%q overall=%q", met.FanoutTarget, met.MemoryTarget, met.OverallTarget)
	}

	fanoutMissed := fullTestReport()
	fanoutMissed.Changes[19].FromReturn = 5*time.Second + time.Millisecond
	if code := EvaluateReport(&fanoutMissed); code != 0 {
		t.Fatalf("fanout missed exit = %d, want 0", code)
	}
	if fanoutMissed.FanoutTarget != TargetMissed || fanoutMissed.MemoryTarget != TargetMet || fanoutMissed.OverallTarget != TargetMissed {
		t.Fatalf("unexpected fanout missed statuses: fanout=%q mem=%q overall=%q", fanoutMissed.FanoutTarget, fanoutMissed.MemoryTarget, fanoutMissed.OverallTarget)
	}

	missingNode := fullTestReport()
	missingNode.Changes[0].ReceivedNodes = 249
	missingNode.Changes[0].MissingNodes = 1
	if code := EvaluateReport(&missingNode); code != 0 {
		t.Fatalf("missing recipient exit = %d, want 0", code)
	}
	if missingNode.FanoutTarget != TargetMissed {
		t.Fatalf("expected target missed when a node timed out, got %q", missingNode.FanoutTarget)
	}

	memMissed := fullTestReport()
	memMissed.MemAfterStorm.VmRSSBytes = (256 << 20) + 1
	if code := EvaluateReport(&memMissed); code != 0 {
		t.Fatalf("mem missed exit = %d, want 0", code)
	}
	if memMissed.MemoryTarget != TargetMissed || memMissed.OverallTarget != TargetMissed {
		t.Fatalf("unexpected mem missed statuses: mem=%q overall=%q", memMissed.MemoryTarget, memMissed.OverallTarget)
	}

	missingMem := fullTestReport()
	missingMem.HasMemAfterStorm = false
	if code := EvaluateReport(&missingMem); code != 1 {
		t.Fatalf("missing measurement exit = %d, want 1", code)
	}
	if missingMem.MemoryTarget != TargetMissing || missingMem.OverallTarget != TargetMissing {
		t.Fatalf("unexpected missing statuses: mem=%q overall=%q", missingMem.MemoryTarget, missingMem.OverallTarget)
	}

	fewChanges := fullTestReport()
	fewChanges.Changes = fewChanges.Changes[:19]
	if code := EvaluateReport(&fewChanges); code != 1 {
		t.Fatalf("too few changes exit = %d, want 1", code)
	}
}

func TestFormatReport_NoSensitiveIdentifiers(t *testing.T) {
	r := fullTestReport()
	r.EnrollRefusals = 12
	r.EnrollRetries = 12
	r.ConnectRefusals = 4
	r.ConnectRetries = 4
	r.ReconnectRefusals = 9
	r.ReconnectRetries = 9
	EvaluateReport(&r)
	text := FormatReport(r)

	for _, want := range []string{
		"networks=5 nodes_per_network=50 total_nodes=250",
		"fanout_from_commit_p50_ms=",
		"fanout_from_commit_p95_ms=",
		"fanout_from_commit_max_ms=",
		"fanout_from_start_p50_ms=",
		"fanout_from_start_p95_ms=",
		"fanout_from_start_max_ms=",
		"fanout_missing_nodes=0",
		"vmrss_after_enroll_mib=",
		"vmhwm_after_storm_mib=",
		"fanout_target=target met",
		"controller_memory_target=target met",
		"overall_target=target met",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("report missing %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{"zhpa_", "127.0.0.1", "198.18.", "100.64."} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("report leaked %q", forbidden)
		}
	}

	entry := KeyEntry{NetworkID: "11111111-1111-4111-8111-111111111111"}
	if got := fmt.Sprintf("%s %v %#v", entry, entry, entry); got != strings.Join([]string{diag.Redacted, diag.Redacted, diag.Redacted}, " ") {
		t.Fatalf("KeyEntry not redacted: %q", got)
	}
}
