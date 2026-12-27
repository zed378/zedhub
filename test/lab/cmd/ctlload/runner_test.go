package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestParseArgs_ValidAndRejectsBadValues(t *testing.T) {
	cfg, err := parseArgs([]string{
		"--controller-url", "https://127.0.0.1:443",
		"--controller-id", "controller.zhlab.test",
		"--ca-file", "/tmp/ca.crt",
		"--keys-file", "/tmp/keys.txt",
		"--admin-bin", "/tmp/zedhub-controller",
		"--db", "/tmp/controller.db",
		"--pepper-file", "/tmp/pepper.key",
		"--controller-pid-file", "/tmp/ctrl.pid",
		"--relay-name", "relay1",
		"--restart-req-fifo", "/tmp/req.fifo",
		"--restart-resp-fifo", "/tmp/resp.fifo",
		"--networks", "5",
		"--nodes-per-network", "50",
		"--changes", "20",
	})
	if err != nil {
		t.Fatalf("parseArgs failed: %v", err)
	}
	if cfg.networks != 5 || cfg.nodesPerNetwork != 50 || cfg.changes != 20 {
		t.Fatalf("unexpected counts: %+v", cfg)
	}

	if _, err := parseArgs([]string{"--changes", "19"}); err == nil {
		t.Fatal("expected error for fewer than 20 changes")
	}
}

func TestRunLoad_EndToEndWithFakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k1, err := preauthkey.Generate()
		if err != nil {
			t.Fatal(err)
		}
		id1, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		id2, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		keyEntries := []KeyEntry{
			{NetworkIdx: 0, NetworkID: "11111111-1111-4111-8111-111111111111", Preauth: k1, Identity: id1},
			{NetworkIdx: 1, NetworkID: "22222222-2222-4222-8222-222222222222", Preauth: k1, Identity: id2},
		}
		cfg := cliConfig{
			networks:        2,
			nodesPerNetwork: 1,
			changes:         20,
			enrollWorkers:   2,
			fanoutTimeout:   30 * time.Second,
			maxBackoff:      time.Second,
			baseStunPort:    3478,
		}

		var mu sync.Mutex
		now := time.Now()
		var trackers []*NetmapTracker
		var notify func()
		epochBase := uint64(1)
		relayRev := uint64(1)
		memCalls := 0

		pushAll := func(epochB, rRev uint64) {
			mu.Lock()
			ts := append([]*NetmapTracker(nil), trackers...)
			nfn := notify
			mu.Unlock()
			for i, tr := range ts {
				env := &controlv1.NetmapEnvelope{
					HistoryEpoch:   epochB<<32 | uint64(i+1),
					Seq:            1,
					PolicyRevision: rRev,
					Payload: &controlv1.NetmapEnvelope_Snapshot{
						Snapshot: &controlv1.NetmapSnapshot{
							RelayMap: &controlv1.RelayMap{Revision: rRev},
						},
					},
				}
				if err := tr.HandleNetmap(t.Context(), env); err != nil {
					t.Errorf("HandleNetmap: %v", err)
				}
			}
			if nfn != nil {
				nfn()
			}
		}

		deps := LoadDeps{
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			},
			Enroll: func(_ context.Context, entry KeyEntry, _ []byte) (*controlv1.SelfNode, error) {
				return &controlv1.SelfNode{
					NodeId:    fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", entry.NetworkIdx+1),
					NetworkId: entry.NetworkID,
				}, nil
			},
			StartFleet: func(_ context.Context, nodes []enrolledNode, onNotify func()) (*fleetHandle, error) {
				mu.Lock()
				notify = onNotify
				trackers = make([]*NetmapTracker, len(nodes))
				for i := range nodes {
					if nodes[i].identity == nil {
						t.Errorf("enrolled node %d missing identity", i)
					}
					trackers[i] = NewNetmapTracker(func() time.Time {
						mu.Lock()
						defer mu.Unlock()
						return now
					}, onNotify)
				}
				ts := append([]*NetmapTracker(nil), trackers...)
				mu.Unlock()
				pushAll(epochBase, relayRev)
				return &fleetHandle{
					trackers: ts,
					stop:     func() {},
				}, nil
			},
			ReadMemory: func() (ProcMemory, error) {
				mu.Lock()
				memCalls++
				rss := int64(64+memCalls*16) << 20
				mu.Unlock()
				return ProcMemory{VmRSSBytes: rss, VmHWMBytes: rss + (16 << 20), HasRSS: true, HasHWM: true}, nil
			},
			ApplyChange: func(_ context.Context, _ int, _ int) error {
				mu.Lock()
				now = now.Add(50 * time.Millisecond)
				relayRev++
				eb, rr := epochBase, relayRev
				mu.Unlock()
				go func() {
					mu.Lock()
					now = now.Add(150 * time.Millisecond)
					mu.Unlock()
					pushAll(eb, rr)
				}()
				return nil
			},
			RestartController: func(_ context.Context) error {
				mu.Lock()
				epochBase++
				eb, rr := epochBase, relayRev
				mu.Unlock()
				go func() {
					mu.Lock()
					now = now.Add(250 * time.Millisecond)
					mu.Unlock()
					pushAll(eb, rr)
				}()
				return nil
			},
		}

		report, err := runLoad(t.Context(), cfg, keyEntries, deps)
		if err != nil {
			t.Fatalf("runLoad failed: %v", err)
		}
		if code := EvaluateReport(&report); code != 0 {
			t.Fatalf("EvaluateReport = %d, want 0", code)
		}
		if report.OverallTarget != TargetMet {
			t.Fatalf("OverallTarget = %q, want %q", report.OverallTarget, TargetMet)
		}
		if len(report.Changes) != 20 {
			t.Fatalf("len(Changes) = %d, want 20", len(report.Changes))
		}
		if memCalls != 3 {
			t.Fatalf("ReadMemory called %d times, want 3", memCalls)
		}
	})
}

func TestRunLoad_MissingMemoryReturnsExitOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k1, err := preauthkey.Generate()
		if err != nil {
			t.Fatal(err)
		}
		id1, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		keyEntries := []KeyEntry{
			{NetworkIdx: 0, NetworkID: "11111111-1111-4111-8111-111111111111", Preauth: k1, Identity: id1},
		}
		cfg := cliConfig{
			networks:        1,
			nodesPerNetwork: 1,
			changes:         20,
			enrollWorkers:   1,
			fanoutTimeout:   30 * time.Second,
			maxBackoff:      time.Second,
			baseStunPort:    3478,
		}
		now := time.Now()
		var tr *NetmapTracker
		var notify func()
		epochBase := uint64(1)
		relayRev := uint64(1)
		push := func() {
			env := &controlv1.NetmapEnvelope{
				HistoryEpoch:   epochBase<<32 | 1,
				Seq:            1,
				PolicyRevision: relayRev,
				Payload: &controlv1.NetmapEnvelope_Snapshot{
					Snapshot: &controlv1.NetmapSnapshot{
						RelayMap: &controlv1.RelayMap{Revision: relayRev},
					},
				},
			}
			_ = tr.HandleNetmap(t.Context(), env)
			if notify != nil {
				notify()
			}
		}
		deps := LoadDeps{
			Now: func() time.Time { return now },
			Enroll: func(_ context.Context, entry KeyEntry, _ []byte) (*controlv1.SelfNode, error) {
				return &controlv1.SelfNode{NodeId: "aaaaaaaa-aaaa-4aaa-8aaa-000000000001", NetworkId: entry.NetworkID}, nil
			},
			StartFleet: func(_ context.Context, _ []enrolledNode, onNotify func()) (*fleetHandle, error) {
				notify = onNotify
				tr = NewNetmapTracker(func() time.Time { return now }, onNotify)
				push()
				return &fleetHandle{trackers: []*NetmapTracker{tr}, stop: func() {}}, nil
			},
			ReadMemory: func() (ProcMemory, error) { return ProcMemory{}, errProcStatusInvalid },
			ApplyChange: func(_ context.Context, _ int, _ int) error {
				relayRev++
				push()
				return nil
			},
			RestartController: func(_ context.Context) error {
				epochBase++
				push()
				return nil
			},
		}
		report, err := runLoad(t.Context(), cfg, keyEntries, deps)
		if err != nil {
			t.Fatalf("runLoad failed: %v", err)
		}
		if code := EvaluateReport(&report); code != 1 {
			t.Fatalf("EvaluateReport = %d, want 1 when /proc memory missing", code)
		}
	})
}
