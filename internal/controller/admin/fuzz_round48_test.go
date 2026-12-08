package admin

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// P1-03/AB-21: compare field validation with a separate grammar and keep
// malformed input out of diagnostics, including UUID-shaped network names.
func FuzzNetworkName(f *testing.F) {
	for _, seed := range []string{"", "mesh", "Mesh_1.test-2", "a b", "é", "x\n", strings.Repeat("a", 64), strings.Repeat("a", 65), "00000000-0000-4000-8000-000000000001", "ABCDEF00-0000-4000-8000-000000000001", "ffffffff-ffff-ffff-ffff-ffffffffffff"} {
		f.Add(seed)
	}
	nameGrammar := regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z`)
	uuidShape := regexp.MustCompile(`\A[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\z`)
	f.Fuzz(func(t *testing.T, name string) {
		if len(name) > 4096 {
			return
		}
		err := validateNetworkName(name)
		want := nameGrammar.MatchString(name) && !uuidShape.MatchString(name)
		if (err == nil) != want {
			t.Fatal("network name validation disagrees with grammar")
		}
		if looksLikeNonCanonicalUUID(name) != uuidShape.MatchString(name) {
			t.Fatal("UUID shape classification disagrees with grammar")
		}
		if err != nil && (!errors.Is(err, store.ErrInvalidInput) || safeExitMessage(err) != store.ErrInvalidInput.Error()) {
			t.Fatal("invalid name did not produce the fixed diagnostic")
		}
		if (validateNetworkName(name) == nil) != want {
			t.Fatal("validation is not deterministic")
		}
		if want && validateNetworkName(name+"\x00") == nil {
			t.Fatal("appending a forbidden byte preserved acceptance")
		}
	})
}

// ADR-032/P1-05: moving the clock forward must never make a credential active
// again; revocation and single-use consumption dominate expiry presentation.
func FuzzCredentialStateMonotonic(f *testing.F) {
	f.Add(int64(100), int64(99), int64(100), false, false, false)
	f.Add(int64(100), int64(101), int64(99), true, true, false)
	f.Add(int64(100), int64(99), int64(101), false, true, true)
	f.Fuzz(func(t *testing.T, expiry, earlier, later int64, reusable, consumed, revoked bool) {
		if earlier > later {
			earlier, later = later, earlier
		}
		c := store.PreAuthCredential{ExpiresAt: expiry, Reusable: reusable}
		marker := int64(1)
		if consumed {
			c.ConsumedAt = &marker
		}
		if revoked {
			c.RevokedAt = &marker
		}
		first, last := credentialState(c, earlier), credentialState(c, later)
		if first != "active" && last == "active" {
			t.Fatal("forward clock reactivated credential presentation")
		}
		for _, now := range []int64{earlier, later} {
			want := "active"
			switch {
			case revoked:
				want = "revoked"
			case consumed && !reusable:
				want = "consumed"
			case now >= expiry:
				want = "expired"
			}
			if credentialState(c, now) != want {
				t.Fatal("credential lifecycle precedence changed")
			}
		}
	})
}
