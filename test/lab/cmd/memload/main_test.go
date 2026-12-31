package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestComputeMilestones_FullAndPartial(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	ts := make([]time.Time, 20)
	for i := range ts {
		ts[i] = t0.Add(time.Duration(i+1) * 100 * time.Millisecond)
	}
	got := ComputeMilestones(t0, ts, 20)
	if got.ReconnectedNodes != 20 || got.MissingNodes != 0 {
		t.Fatalf("counts = (%d, %d), want (20, 0)", got.ReconnectedNodes, got.MissingNodes)
	}
	if got.TimeTo50PctMS != 1000 {
		t.Fatalf("TimeTo50PctMS = %d, want 1000", got.TimeTo50PctMS)
	}
	if got.TimeTo95PctMS != 1900 {
		t.Fatalf("TimeTo95PctMS = %d, want 1900", got.TimeTo95PctMS)
	}
	if got.TimeTo100PctMS != 2000 {
		t.Fatalf("TimeTo100PctMS = %d, want 2000", got.TimeTo100PctMS)
	}

	// Partial completion: only 10 of 20 nodes reconnected.
	partial := make([]time.Time, 20)
	for i := 0; i < 10; i++ {
		partial[i] = t0.Add(time.Duration(i+1) * 50 * time.Millisecond)
	}
	pg := ComputeMilestones(t0, partial, 20)
	if pg.ReconnectedNodes != 10 || pg.MissingNodes != 10 {
		t.Fatalf("partial counts = (%d, %d), want (10, 10)", pg.ReconnectedNodes, pg.MissingNodes)
	}
	if pg.TimeTo50PctMS != 500 {
		t.Fatalf("partial TimeTo50PctMS = %d, want 500", pg.TimeTo50PctMS)
	}
	if pg.TimeTo95PctMS != -1 || pg.TimeTo100PctMS != -1 {
		t.Fatalf("expected unreached p95/p100 to be -1, got (%d, %d)", pg.TimeTo95PctMS, pg.TimeTo100PctMS)
	}
}

func TestEvaluateControllerRSS(t *testing.T) {
	if got := EvaluateControllerRSS(256<<20, true); got != TargetMet {
		t.Fatalf("256 MiB = %q, want %q", got, TargetMet)
	}
	if got := EvaluateControllerRSS((256<<20)+1, true); got != TargetMissed {
		t.Fatalf("256 MiB + 1 = %q, want %q", got, TargetMissed)
	}
	if got := EvaluateControllerRSS(0, false); got != TargetMissing {
		t.Fatalf("invalid reading = %q, want %q", got, TargetMissing)
	}
}

func TestParseProcStatus_ValidAndInvalid(t *testing.T) {
	raw := "Name:\tzedhubd\nVmHWM:\t   65536 kB\nVmRSS:\t   49152 kB\n"
	got, err := ParseProcStatus(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseProcStatus failed: %v", err)
	}
	if got.VmRSSBytes != 49152*1024 || got.VmHWMBytes != 65536*1024 {
		t.Fatalf("got (%d, %d), want (%d, %d)", got.VmRSSBytes, got.VmHWMBytes, 49152*1024, 65536*1024)
	}
	if _, err := ParseProcStatus(strings.NewReader("VmRSS:\t1024 kB\n")); err == nil {
		t.Fatal("expected error when VmHWM is missing")
	}
	if _, err := ParseProcStatus(strings.NewReader("VmRSS:\t10 MB\nVmHWM:\t20 MB\n")); err == nil {
		t.Fatal("expected error for non-kB unit")
	}
}

func TestNetmapTracker_ReconnectEpoch(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	tr := NewNetmapTracker(func() time.Time { return now }, nil)

	env1 := &controlv1.NetmapEnvelope{
		HistoryEpoch: uint64(1) << 32,
		Seq:          1,
		Payload:      &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
	}
	if err := tr.HandleNetmap(context.Background(), env1); err != nil {
		t.Fatalf("HandleNetmap env1 failed: %v", err)
	}
	tr.ArmReconnect(1)

	// Same epoch base must not count as a post-restart snapshot.
	now = now.Add(time.Second)
	if err := tr.HandleNetmap(context.Background(), env1); err != nil {
		t.Fatalf("HandleNetmap repeat failed: %v", err)
	}
	if !tr.Observation().ReconnectAt.IsZero() {
		t.Fatal("same epoch base unexpectedly satisfied reconnect")
	}

	// Higher epoch base satisfies reconnect.
	now = now.Add(time.Second)
	env2 := &controlv1.NetmapEnvelope{
		HistoryEpoch: uint64(2) << 32,
		Seq:          1,
		Payload:      &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
	}
	if err := tr.HandleNetmap(context.Background(), env2); err != nil {
		t.Fatalf("HandleNetmap env2 failed: %v", err)
	}
	if got := tr.Observation().ReconnectAt; !got.Equal(now) {
		t.Fatalf("ReconnectAt = %v, want %v", got, now)
	}
}

func TestStormReport_RedactionAndTargets(t *testing.T) {
	r := StormReport{
		Mode:                modeStorm,
		Networks:            5,
		NodesPerNetwork:     50,
		TotalNodes:          250,
		ControllerRSSMax:    128 << 20,
		ControllerRSSTarget: EvaluateControllerRSS(128<<20, true),
		ReconnectTimeTarget: NoTarget,
		RefusalsTarget:      NoTarget,
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	text := string(data)
	for _, want := range []string{`"controller_rss_target":"target met"`, `"reconnect_time_target":"no target"`, `"refusals_target":"no target"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("json missing %s: %s", want, text)
		}
	}
	for _, bad := range []string{"zhpa_", "127.0.0.1", "198.18.", "100.64."} {
		if strings.Contains(text, bad) {
			t.Fatalf("json leaked %q", bad)
		}
	}

	entry := KeyEntry{NetworkID: "11111111-1111-4111-8111-111111111111"}
	if got := fmt.Sprintf("%s %v %#v", entry, entry, entry); got != strings.Join([]string{diag.Redacted, diag.Redacted, diag.Redacted}, " ") {
		t.Fatalf("KeyEntry not redacted: %q", got)
	}
}

func TestParseArgs_Validation(t *testing.T) {
	// Missing required storm flags must fail.
	if _, err := parseArgs([]string{
		"-mode", "storm",
		"-controller-url", "https://127.0.0.1:443",
		"-controller-id", "ctrl.test",
		"-ca-file", "/tmp/ca.crt",
		"-keys-file", "/tmp/keys.txt",
	}); err == nil {
		t.Fatal("expected error when storm FIFO/pid flags are missing")
	}

	// Silent mode does not require storm FIFO/pid flags.
	cfg, err := parseArgs([]string{
		"-mode", "silent",
		"-controller-url", "https://127.0.0.1:443",
		"-controller-id", "ctrl.test",
		"-ca-file", "/tmp/ca.crt",
		"-keys-file", "/tmp/keys.txt",
		"-networks", "1",
		"-nodes-per-network", "48",
	})
	if err != nil {
		t.Fatalf("valid silent args rejected: %v", err)
	}
	if cfg.mode != modeSilent || cfg.nodesPerNetwork != 48 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	// Relative paths must fail.
	if _, err := parseArgs([]string{
		"-mode", "silent",
		"-controller-url", "https://127.0.0.1:443",
		"-controller-id", "ctrl.test",
		"-ca-file", "ca.crt",
		"-keys-file", "/tmp/keys.txt",
	}); err == nil {
		t.Fatal("expected error for relative ca-file path")
	}
}
