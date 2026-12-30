package abuse

import (
	"bytes"
	"errors"
	"runtime"
	"testing"

	"github.com/zed378/zedhub/internal/agent/state"
)

func abuseStateFixture(t testing.TB) (state.HMACKey, state.Record) {
	t.Helper()
	key, err := state.NewHMACKey(bytes.Repeat([]byte{0xa5}, state.HMACKeySize))
	if err != nil {
		t.Fatal(err)
	}
	rec := state.Record{
		BootID:                 [16]byte{3},
		NetworkID:              "11111111-1111-4111-8111-111111111111",
		RecipientNodeID:        "22222222-2222-4222-8222-222222222222",
		MachinePublicKey:       [32]byte{4},
		NodePublicKey:          [32]byte{5},
		LastObservedWallUnixNs: 123,
		RevisionFloor:          9,
		Pending:                true,
		PendingCandidate:       state.CandidateMeta{PolicyRevision: 9, HistoryEpoch: 2, Seq: 7},
		HasCommitted:           true,
		CommittedInstall:       state.CandidateMeta{PolicyRevision: 8, HistoryEpoch: 1, Seq: 6},
		ControllerOrigin:       "https://controller.example",
	}
	return key, rec
}

// ADR-108/AB-13: retrying first enrollment must not reset an installed floor.
func TestAB13_EnrollmentInitialRecordPreservesFloor(t *testing.T) {
	store, err := state.OpenFileStore(stateDir(t))
	if errors.Is(err, state.ErrUnsupportedPlatform) && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("no protected storage on this system")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, rec := abuseStateFixture(t)
	binding := state.ExpectedBinding{NetworkID: rec.NetworkID, RecipientNodeID: rec.RecipientNodeID, MachinePublicKey: rec.MachinePublicKey, NodePublicKey: rec.NodePublicKey, ControllerOrigin: rec.ControllerOrigin}
	if err := store.Initialize(binding, false); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := store.Initialize(binding, false); err != nil {
		t.Fatal(err)
	}
	got, exists, err := store.Load(binding, true)
	if err != nil || !exists || got == nil || *got != rec {
		t.Fatalf("enrollment retry changed floor: exists=%v err=%v", exists, err)
	}
}

// AB-04: tampered and truncated protected records must never decode.
func TestAB04_StateRecordTamperAndTruncation(t *testing.T) {
	key, rec := abuseStateFixture(t)
	raw, err := state.EncodeRecord(key, rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{0, len(raw) / 2, len(raw) - 1} {
		mutated := bytes.Clone(raw)
		mutated[index] ^= 1
		if _, err := state.DecodeAndVerifyRecord(key, mutated, nil); err == nil {
			t.Fatalf("tampered record accepted at byte %d", index)
		}
	}
	for _, size := range []int{0, 1, len(raw) - 1} {
		if _, err := state.DecodeAndVerifyRecord(key, raw[:size], nil); err == nil {
			t.Fatalf("truncated record accepted at size %d", size)
		}
	}
}

// AB-13: an authenticated lower revision cannot replace the durable floor.
func TestAB13_StateRevisionFloorRollback(t *testing.T) {
	store, err := state.OpenFileStore(stateDir(t))
	if errors.Is(err, state.ErrUnsupportedPlatform) && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("no protected storage on this system")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, high := abuseStateFixture(t)
	if err := store.Save(high); err != nil {
		t.Fatal(err)
	}
	low := high
	low.RevisionFloor--
	low.Pending = false
	low.PendingCandidate = state.CandidateMeta{}
	low.HasCommitted = false
	low.CommittedInstall = state.CandidateMeta{}
	if err := store.Save(low); !errors.Is(err, state.ErrRevisionRollback) {
		t.Fatalf("lower floor was not rejected: %v", err)
	}
}
