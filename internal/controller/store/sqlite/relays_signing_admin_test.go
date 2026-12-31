package sqlite_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"

	"path/filepath"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func randSigningKeyID(t *testing.T) [store.RelayKeyIDLength]byte {
	t.Helper()
	var id [store.RelayKeyIDLength]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if id == ([store.RelayKeyIDLength]byte{}) {
		id[0] = 1
	}
	return id
}

func openRelaySigningTestStore(t *testing.T) *sqlite.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "relay_signing_admin.db")
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSQLite_GenerateRotateRetireAndReplaceSigningKeys(t *testing.T) {
	ctx := context.Background()
	s := openRelaySigningTestStore(t)
	now := int64(1770003000)

	// Rotate fails when no active key exists.
	k1 := randSigningKeyID(t)
	k1Pub := randBytes32(t)
	if _, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:      k1,
		PublicKey:  k1Pub,
		CreatedAt:  now,
		ActivateAt: now + store.RelayKeyActivateLeadSeconds,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rotate without active key err = %v, want ErrConflict", err)
	}

	// Generate with ActivateAt != CreatedAt rejected.
	if _, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k1,
		PublicKey:  k1Pub,
		CreatedAt:  now,
		ActivateAt: now + 10,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("generate with delayed activate_at err = %v, want ErrInvalidInput", err)
	}

	// Audit fault rolls back generate.
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if _, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k1,
		PublicKey:  k1Pub,
		CreatedAt:  now,
		ActivateAt: now,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); err == nil {
		t.Fatal("expected audit fault on generate")
	}
	s.SetFaultHookForTesting("")
	if st, err := s.ReadRelayState(ctx, now); err != nil || st.Revision != 0 || len(st.SigningKeys) != 0 {
		t.Fatalf("state mutated after generate rollback: %+v err=%v", st, err)
	}

	// First generate activates immediately.
	gen1, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k1,
		PublicKey:  k1Pub,
		CreatedAt:  now,
		ActivateAt: now,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	})
	if err != nil {
		t.Fatalf("GenerateRelaySigningKey K1: %v", err)
	}
	if gen1.ActivateAt != now || gen1.VerifyUntil != nil || gen1.RetiredAt != nil {
		t.Fatalf("unexpected K1: %+v", gen1)
	}

	// Second generate refused while active key exists.
	k2 := randSigningKeyID(t)
	k2Pub := randBytes32(t)
	if _, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k2,
		PublicKey:  k2Pub,
		CreatedAt:  now + 1,
		ActivateAt: now + 1,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now+1),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second generate err = %v, want ErrConflict", err)
	}

	// Rotate creates pending K2 (+2m) and sets K1 verify_until (+2m+10m).
	rot1, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:                 k2,
		PublicKey:             k2Pub,
		CreatedAt:             now + 10,
		ActivateAt:            now + 10 + store.RelayKeyActivateLeadSeconds,
		ExpectedPreviousKeyID: k1,
		Audit:                 testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now+10),
	})
	if err != nil {
		t.Fatalf("RotateRelaySigningKey K2: %v", err)
	}
	wantVerifyUntil := now + 10 + store.RelayKeyActivateLeadSeconds + store.RelayKeyVerifyOverlapSeconds
	if rot1.Previous.KeyID != k1 || rot1.Previous.VerifyUntil == nil || *rot1.Previous.VerifyUntil != wantVerifyUntil {
		t.Fatalf("unexpected previous key after rotate: %+v", rot1.Previous)
	}

	// Second rotate and generate refused while K2 is pending.
	k3 := randSigningKeyID(t)
	k3Pub := randBytes32(t)
	if _, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:      k3,
		PublicKey:  k3Pub,
		CreatedAt:  now + 20,
		ActivateAt: now + 20 + store.RelayKeyActivateLeadSeconds,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now+20),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rotate with pending key err = %v, want ErrConflict", err)
	}
	if _, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k3,
		PublicKey:  k3Pub,
		CreatedAt:  now + 20,
		ActivateAt: now + 20,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now+20),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("generate with pending key err = %v, want ErrConflict", err)
	}

	// Once K2 activates, K3 and K4 may be rotated in; K5 would exceed 4 advertised keys.
	t3 := now + 10 + store.RelayKeyActivateLeadSeconds
	if _, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:      k3,
		PublicKey:  k3Pub,
		CreatedAt:  t3,
		ActivateAt: t3 + store.RelayKeyActivateLeadSeconds,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, t3),
	}); err != nil {
		t.Fatalf("rotate K3: %v", err)
	}
	k4 := randSigningKeyID(t)
	k4Pub := randBytes32(t)
	t4 := t3 + store.RelayKeyActivateLeadSeconds
	if _, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:      k4,
		PublicKey:  k4Pub,
		CreatedAt:  t4,
		ActivateAt: t4 + store.RelayKeyActivateLeadSeconds,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, t4),
	}); err != nil {
		t.Fatalf("rotate K4: %v", err)
	}
	k5 := randSigningKeyID(t)
	k5Pub := randBytes32(t)
	t5 := t4 + store.RelayKeyActivateLeadSeconds
	if _, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:      k5,
		PublicKey:  k5Pub,
		CreatedAt:  t5,
		ActivateAt: t5 + store.RelayKeyActivateLeadSeconds,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, t5),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("5th advertised key rotate err = %v, want ErrConflict", err)
	}

	// Once K1's verify_until passes, only 3 keys are advertised so K5 is allowed.
	tAfterK1 := wantVerifyUntil
	if _, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:      k5,
		PublicKey:  k5Pub,
		CreatedAt:  tAfterK1,
		ActivateAt: tAfterK1 + store.RelayKeyActivateLeadSeconds,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, tAfterK1),
	}); err != nil {
		t.Fatalf("rotate K5 after K1 expired: %v", err)
	}

	// Retiring the active key (K4) without ForceNoSigning fails even while verify-only keys (K2, K3) and pending K5 exist.
	if _, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
		KeyID:   k4,
		NowUnix: tAfterK1 + 1,
		Audit:   testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, tAfterK1+1),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retire sole active without force err = %v, want ErrConflict", err)
	}

	// Compromising K4 with replacement K6 succeeds in one tx even with 4 advertised keys.
	k6 := randSigningKeyID(t)
	k6Pub := randBytes32(t)
	tComp := tAfterK1 + 1
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if _, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
		KeyID:       k4,
		NowUnix:     tComp,
		Compromised: true,
		Replacement: &store.CreateRelaySigningKeyParams{
			KeyID:      k6,
			PublicKey:  k6Pub,
			CreatedAt:  tComp,
			ActivateAt: tComp,
			Audit:      testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, tComp),
		},
		Audit: testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, tComp),
	}); err == nil {
		t.Fatal("expected audit fault on compromise retire")
	}
	s.SetFaultHookForTesting("")

	stBeforeComp, err := s.ReadRelayState(ctx, tComp)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range stBeforeComp.SigningKeys {
		if k.KeyID == k6 {
			t.Fatal("replacement K6 leaked after audit rollback")
		}
	}
	if len(stBeforeComp.CompromisedKeyIDs) != 0 {
		t.Fatal("compromised list changed after audit rollback")
	}

	res, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
		KeyID:       k4,
		NowUnix:     tComp,
		Compromised: true,
		Replacement: &store.CreateRelaySigningKeyParams{
			KeyID:      k6,
			PublicKey:  k6Pub,
			CreatedAt:  tComp,
			ActivateAt: tComp,
			Audit:      testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, tComp),
		},
		Audit: testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, tComp),
	})
	if err != nil {
		t.Fatalf("compromise K4: %v", err)
	}
	if res.Retired.CompromisedAt == nil || *res.Retired.CompromisedAt != tComp || res.Replacement == nil || res.Replacement.KeyID != k6 {
		t.Fatalf("unexpected compromise result: %+v", res)
	}
	stAfterComp, err := s.ReadRelayState(ctx, tComp)
	if err != nil {
		t.Fatal(err)
	}
	if stAfterComp.Revision != stBeforeComp.Revision+1 {
		t.Fatalf("feed revision = %d, want %d (single tx)", stAfterComp.Revision, stBeforeComp.Revision+1)
	}
	if len(stAfterComp.CompromisedKeyIDs) != 1 || stAfterComp.CompromisedKeyIDs[0] != k4 {
		t.Fatalf("compromised list = %x, want [%x]", stAfterComp.CompromisedKeyIDs, k4)
	}
	foundK6 := false
	for _, k := range stAfterComp.SigningKeys {
		if k.KeyID == k4 {
			t.Fatal("compromised K4 still advertised")
		}
		if k.KeyID == k6 {
			foundK6 = true
		}
	}
	if !foundK6 {
		t.Fatal("replacement K6 missing from feed state")
	}

	// Retiring a verify-only key (K2) succeeds without ForceNoSigning.
	if _, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
		KeyID:   k2,
		NowUnix: tComp + 1,
		Audit:   testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, tComp+1),
	}); err != nil {
		t.Fatalf("retire verify-only K2 without force: %v", err)
	}
}

func TestSQLite_ConcurrentRotateSigningKeyOnlyOneWins(t *testing.T) {
	ctx := context.Background()
	s := openRelaySigningTestStore(t)
	now := int64(1770004000)

	k1 := randSigningKeyID(t)
	if _, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k1,
		PublicKey:  randBytes32(t),
		CreatedAt:  now,
		ActivateAt: now,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); err != nil {
		t.Fatalf("generate K1: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		i := i
		kid := randSigningKeyID(t)
		pub := randBytes32(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
				KeyID:                 kid,
				PublicKey:             pub,
				CreatedAt:             now + 10,
				ActivateAt:            now + 10 + store.RelayKeyActivateLeadSeconds,
				ExpectedPreviousKeyID: k1,
				Audit:                 testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now+10),
			})
		}()
	}
	close(start)
	wg.Wait()

	wins, conflicts := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, store.ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected rotate error: %v", err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("wins=%d conflicts=%d, want 1 and 1 (errs=%v)", wins, conflicts, errs)
	}
}

func TestSQLite_RetirePendingKeyUnboundsActiveKey(t *testing.T) {
	for _, compromised := range []bool{false, true} {
		t.Run(fmt.Sprintf("compromised=%t", compromised), func(t *testing.T) {
			ctx := context.Background()
			s := openRelaySigningTestStore(t)
			now := int64(1770003000)
			active, pending := seedActiveAndPendingKey(t, s, now)

			if _, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
				KeyID: pending, NowUnix: now + 20, Compromised: compromised,
				Audit: testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, now+20),
			}); err != nil {
				t.Fatal(err)
			}
			got := signingKeyByID(t, s, active)
			if got.VerifyUntil != nil || got.RetiredAt != nil {
				t.Fatalf("active key after its successor was retired = %+v, want no verify_until", got)
			}
		})
	}
}

func TestSQLite_CompromiseReplacementYieldsToPendingKey(t *testing.T) {
	ctx := context.Background()
	s := openRelaySigningTestStore(t)
	now := int64(1770003000)
	active, pending := seedActiveAndPendingKey(t, s, now)
	repl := randSigningKeyID(t)

	if _, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
		KeyID: active, NowUnix: now + 20, Compromised: true,
		Replacement: &store.CreateRelaySigningKeyParams{
			KeyID: repl, PublicKey: randBytes32(t), CreatedAt: now + 20, ActivateAt: now + 20,
		},
		Audit: testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, now+20),
	}); err != nil {
		t.Fatal(err)
	}
	want := signingKeyByID(t, s, pending).ActivateAt + store.RelayKeyVerifyOverlapSeconds
	if got := signingKeyByID(t, s, repl); got.VerifyUntil == nil || *got.VerifyUntil != want {
		t.Fatalf("replacement = %+v, want verify_until %d", got, want)
	}
	if got := signingKeyByID(t, s, pending); got.VerifyUntil != nil || got.RetiredAt != nil {
		t.Fatalf("pending key changed: %+v", got)
	}
}

func seedActiveAndPendingKey(t *testing.T, s *sqlite.Store, now int64) (active, pending [store.RelayKeyIDLength]byte) {
	t.Helper()
	ctx := context.Background()
	active, pending = randSigningKeyID(t), randSigningKeyID(t)
	if _, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID: active, PublicKey: randBytes32(t), CreatedAt: now, ActivateAt: now,
		Audit: testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID: pending, PublicKey: randBytes32(t), CreatedAt: now + 10,
		ActivateAt:            now + 10 + store.RelayKeyActivateLeadSeconds,
		ExpectedPreviousKeyID: active,
		Audit:                 testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now+10),
	}); err != nil {
		t.Fatal(err)
	}
	return active, pending
}

func signingKeyByID(t *testing.T, s *sqlite.Store, id [store.RelayKeyIDLength]byte) store.RelaySigningKey {
	t.Helper()
	page, err := s.ListRelaySigningKeys(context.Background(), store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range page.Items {
		if k.KeyID == id {
			return k
		}
	}
	t.Fatal("signing key not found")
	return store.RelaySigningKey{}
}

// AB-08 (ADR-240): after a forced retirement no older key signs again, but
// tokens that it signed before the rotation stay valid until the overlap ends.
func TestAB08_ForcedRetirementLeavesNoSigningKey(t *testing.T) {
	s := openRelaySigningTestStore(t)
	ctx := t.Context()
	now := int64(1_800_000_000)
	old, successor := seedActiveAndPendingKey(t, s, now)
	at := signingKeyByID(t, s, successor).ActivateAt + 1
	retire := func(id [store.RelayKeyIDLength]byte, when int64) {
		t.Helper()
		if _, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
			KeyID: id, NowUnix: when, ForceNoSigning: true,
			Audit: testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, when),
		}); err != nil {
			t.Fatal(err)
		}
	}
	retire(successor, at)
	left := signingKeyByID(t, s, old)
	if left.MaySign(at) {
		t.Fatal("the superseded key signs again")
	}
	if left.RetiredAt != nil || left.VerifyUntil == nil || *left.VerifyUntil <= at {
		t.Fatalf("the superseded key no longer verifies: %+v", left)
	}
	fresh := randSigningKeyID(t)
	if _, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID: fresh, PublicKey: randBytes32(t), CreatedAt: at + 1, ActivateAt: at + 1,
		Audit: testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, at+1),
	}); err != nil {
		t.Fatalf("new key right after the retirement: %v", err)
	}
	if created := signingKeyByID(t, s, fresh); !created.MaySign(at + 1) {
		t.Fatal("the new key does not sign")
	}
}
