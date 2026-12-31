package relaykey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/relaytoken"
)

func syntheticSeed(tag byte) [SeedSize]byte {
	var seed [SeedSize]byte
	for i := range seed {
		seed[i] = tag + byte(i*3+1)
	}
	return seed
}

func testKeyID(b byte) [KeyIDSize]byte {
	var id [KeyIDSize]byte
	for i := range id {
		id[i] = b
	}
	return id
}

func i64(v int64) *int64 { return &v }

func TestKeyRedactionAndMarshal(t *testing.T) {
	// Split literal avoids secret-scanner matches while keeping a recognizable canary.
	canary := "SYNTH" + "_RK_" + "PRIV_" + "0123456789abcdef0123"
	var seed [SeedSize]byte
	copy(seed[:], canary)
	seedHex := hex.EncodeToString(seed[:])

	k := FromSeed(seed)
	if _, ok := k.PublicKey(); !ok {
		t.Fatalf("PublicKey returned ok=false for initialized Key")
	}
	if id, ok := k.KeyID(); !ok || id == ([KeyIDSize]byte{}) {
		t.Fatalf("KeyID returned invalid result: ok=%v", ok)
	}

	type wrapper struct {
		K Key
	}
	w := wrapper{K: k}

	// Go's fmt package handles %p and %T before invoking Formatter, so verify
	// those verbs separately for zero leakage while every other verb must
	// produce the exact "[REDACTED]" string.
	redactedVerbs := []string{
		"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%b", "%o", "%c", "%U", "%e", "%f", "%g",
	}
	for _, verb := range redactedVerbs {
		got := fmt.Sprintf(verb, k)
		if got != "[REDACTED]" {
			t.Fatalf("fmt.Sprintf(%q, k) = %q, want [REDACTED]", verb, got)
		}
		wGot := fmt.Sprintf(verb, w)
		if strings.Contains(wGot, canary) || strings.Contains(wGot, seedHex) {
			t.Fatalf("wrapper fmt.Sprintf(%q, w) leaked secret: %q", verb, wGot)
		}
	}
	for _, verb := range []string{"%p", "%T"} {
		for _, out := range []string{fmt.Sprintf(verb, k), fmt.Sprintf(verb, w)} {
			if strings.Contains(out, canary) || strings.Contains(out, seedHex) {
				t.Fatalf("fmt.Sprintf(%q) leaked secret: %q", verb, out)
			}
		}
	}

	if got := k.String(); got != "[REDACTED]" {
		t.Fatalf("String() = %q, want [REDACTED]", got)
	}
	if got := k.GoString(); got != "[REDACTED]" {
		t.Fatalf("GoString() = %q, want [REDACTED]", got)
	}
	if got := k.LogValue().String(); got != "[REDACTED]" {
		t.Fatalf("LogValue() = %q, want [REDACTED]", got)
	}

	var textBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("key event", "key", k)
	if !strings.Contains(textBuf.String(), "key=[REDACTED]") || strings.Contains(textBuf.String(), canary) {
		t.Fatalf("slog text handler unexpected output: %q", textBuf.String())
	}

	var jsonBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("key event", "key", k)
	if !strings.Contains(jsonBuf.String(), `"key":"[REDACTED]"`) || strings.Contains(jsonBuf.String(), canary) {
		t.Fatalf("slog JSON handler unexpected output: %q", jsonBuf.String())
	}

	if out, err := json.Marshal(k); !errors.Is(err, ErrMarshalDenied) || len(out) != 0 {
		t.Fatalf("json.Marshal(k) = (%q, %v), want (nil, ErrMarshalDenied)", out, err)
	}
	if out, err := json.Marshal(w); !errors.Is(err, ErrMarshalDenied) || len(out) != 0 {
		t.Fatalf("json.Marshal(w) = (%q, %v), want (nil, ErrMarshalDenied)", out, err)
	}
	if out, err := k.MarshalText(); !errors.Is(err, ErrMarshalDenied) || len(out) != 0 {
		t.Fatalf("k.MarshalText() = (%q, %v), want (nil, ErrMarshalDenied)", out, err)
	}
}

func TestKeySignAndZero(t *testing.T) {
	seed := syntheticSeed(0x21)
	priv := ed25519.NewKeyFromSeed(seed[:])
	var wantPub [PublicKeySize]byte
	copy(wantPub[:], priv[ed25519.SeedSize:])
	wantID := relaytoken.KeyID(wantPub)

	k := FromSeed(seed)
	gotPub, ok := k.PublicKey()
	if !ok || gotPub != wantPub {
		t.Fatalf("PublicKey mismatch")
	}
	gotID, ok := k.KeyID()
	if !ok || gotID != wantID {
		t.Fatalf("KeyID mismatch")
	}

	now := int64(1770000000)
	claims := relaytoken.Claims{
		Version:             relaytoken.Version,
		TokenID:             [relaytoken.TokenIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		ControllerID:        "controller.test",
		RelayID:             "55555555-5555-4555-8555-555555555555",
		NetworkID:           "11111111-1111-4111-8111-111111111111",
		SourceNodeID:        "22222222-2222-4222-8222-222222222222",
		SourceMachinePubKey: [32]byte{0x03},
		SourceNodePubKey:    [32]byte{0x01},
		DestNodeID:          "33333333-3333-4333-8333-333333333333",
		DestNodePubKey:      [32]byte{0x02},
		TransportScope:      relaytoken.TransportScopeTCPTLS,
		IssuedAt:            now,
		NotBefore:           now,
		ExpiresAt:           now + 300,
		SessionMax:          now + 86400,
	}

	tok, err := k.Sign(claims)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wire, ok := tok.Bytes()
	if !ok {
		t.Fatalf("Token.Bytes returned false")
	}

	v := relaytoken.NewVerifier()
	if err := v.SetState(relaytoken.State{
		Revision:     1,
		RelayID:      claims.RelayID,
		ControllerID: claims.ControllerID,
		Keys:         []relaytoken.VerificationKey{{KeyID: gotID, PublicKey: gotPub}},
	}); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	adm, err := v.AdmitWithProof(wire, time.Unix(now+10, 0), func(relaytoken.Claims) error { return nil })
	if err != nil {
		t.Fatalf("Admit signed token: %v", err)
	}
	if adm.KeyID != gotID {
		t.Fatalf("admitted KeyID mismatch")
	}

	// Mismatched non-zero KeyID must be refused.
	badClaims := claims
	badClaims.KeyID = testKeyID(0xee)
	if _, err := k.Sign(badClaims); !errors.Is(err, relaytoken.ErrMalformed) {
		t.Fatalf("Sign mismatched KeyID err = %v, want relaytoken.ErrMalformed", err)
	}

	// Zeroed and uninitialized keys must refuse every operation.
	k.Zero()
	if _, ok := k.PublicKey(); ok {
		t.Fatalf("PublicKey succeeded after Zero")
	}
	if _, ok := k.KeyID(); ok {
		t.Fatalf("KeyID succeeded after Zero")
	}
	if _, err := k.Sign(claims); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Sign after Zero err = %v, want ErrInvalidKey", err)
	}

	var empty Key
	if _, err := empty.Sign(claims); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Sign empty Key err = %v, want ErrInvalidKey", err)
	}
}

func TestParseAndFormatFileName(t *testing.T) {
	id := [KeyIDSize]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	name := FileName(id)
	if name != "0123456789abcdef.key" {
		t.Fatalf("FileName = %q, want 0123456789abcdef.key", name)
	}
	parsed, ok := ParseFileName(name)
	if !ok || parsed != id {
		t.Fatalf("ParseFileName valid failed: got (%x, %v)", parsed, ok)
	}

	badNames := []string{
		"",
		".key",
		"0000000000000000.key",
		"0123456789ABCDEF.key", // gitleaks:allow -- synthetic file name.
		"0123456789abcdeF.key",
		"0123456789abcdef.KEY", // gitleaks:allow -- synthetic file name.
		"0123456789abcdef.pem",
		"0123456789abcdef",
		"0123456789abcde.key", // gitleaks:allow -- synthetic file name.
		"0123456789abcdef0.key",
		"0123456789abcdeg.key",  // gitleaks:allow -- synthetic file name.
		" 0123456789abcdef.key", // gitleaks:allow -- synthetic file name.
		"0123456789abcdef.key ",
		"../0123456789abcdef.key",
		"sub/0123456789abcdef.key", // gitleaks:allow -- synthetic file name.
		".tmp-0123456789abcdef0123456789abcdef.tmp",
		"0123456789abcdef.key.tmp",
	}
	for _, bad := range badNames {
		if _, ok := ParseFileName(bad); ok {
			t.Fatalf("ParseFileName(%q) accepted, want rejected", bad)
		}
	}
}

func TestValidateDirConfig(t *testing.T) {
	base := t.TempDir()
	keys := filepath.Join(base, "keys")
	db := filepath.Join(base, "db")

	if _, _, err := validateDirConfig(keys, db); err != nil {
		t.Fatalf("valid disjoint dirs rejected: %v", err)
	}
	if _, _, err := validateDirConfig("", db); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty keyDir err = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := validateDirConfig(keys, ""); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty dbDir err = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := validateDirConfig(db, db); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("same dir err = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := validateDirConfig(filepath.Join(db, "keys"), db); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("keys inside db err = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := validateDirConfig(base, db); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("db inside keys err = %v, want ErrInvalidConfig", err)
	}
	// Sibling with shared string prefix must be allowed.
	if _, _, err := validateDirConfig(filepath.Join(base, "db-keys"), db); err != nil {
		t.Fatalf("sibling shared prefix rejected: %v", err)
	}
}

func TestSelect(t *testing.T) {
	k1 := testKeyID(0x01)
	k2 := testKeyID(0x02)
	k3 := testKeyID(0x03)
	k4 := testKeyID(0x04)

	cases := []struct {
		name       string
		keys       []store.RelaySigningKey
		now        int64
		wantActive bool
		wantID     [KeyIDSize]byte
		wantDelete [][KeyIDSize]byte
	}{
		{
			name:       "empty",
			keys:       nil,
			now:        1000,
			wantActive: false,
		},
		{
			name: "single_active",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 1000},
			},
			now:        1000,
			wantActive: true,
			wantID:     k1,
		},
		{
			name: "single_pending_not_yet_active",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 1001},
			},
			now:        1000,
			wantActive: false,
		},
		{
			name: "rotation_before_activate_at_selects_old",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900, VerifyUntil: i64(1720)},
				{KeyID: k2, CreatedAt: 1000, ActivateAt: 1120},
			},
			now:        1119,
			wantActive: true,
			wantID:     k1,
		},
		{
			name: "rotation_at_activate_at_selects_new",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900, VerifyUntil: i64(1720)},
				{KeyID: k2, CreatedAt: 1000, ActivateAt: 1120},
			},
			now:        1120,
			wantActive: true,
			wantID:     k2,
		},
		{
			name: "clock_jump_back_never_selects_future_key",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900, VerifyUntil: i64(1720)},
				{KeyID: k2, CreatedAt: 1000, ActivateAt: 1120},
			},
			now:        1050,
			wantActive: true,
			wantID:     k1,
		},
		{
			name: "rotation_verify_until_passed_marks_old_deletable",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900, VerifyUntil: i64(1720)},
				{KeyID: k2, CreatedAt: 1000, ActivateAt: 1120},
			},
			now:        1720,
			wantActive: true,
			wantID:     k2,
			wantDelete: [][KeyIDSize]byte{k1},
		},
		{
			name: "sole_key_verify_until_passed_fails_closed",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900, VerifyUntil: i64(1000)},
			},
			now:        1000,
			wantActive: false,
			wantDelete: [][KeyIDSize]byte{k1},
		},
		{
			name: "compromised_excluded_even_if_newest_and_marked_deletable",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900},
				{KeyID: k2, CreatedAt: 1000, ActivateAt: 1000, RetiredAt: i64(1100), CompromisedAt: i64(1100)},
			},
			now:        1200,
			wantActive: true,
			wantID:     k1,
			wantDelete: [][KeyIDSize]byte{k2},
		},
		{
			name: "compromised_without_retired_still_excluded_and_deletable",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900},
				{KeyID: k2, CreatedAt: 1000, ActivateAt: 1000, CompromisedAt: i64(1100)},
			},
			now:        1050,
			wantActive: true,
			wantID:     k1,
			wantDelete: [][KeyIDSize]byte{k2},
		},
		{
			name: "retired_before_future_retired_at_stays_excluded",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900, RetiredAt: i64(2000)},
			},
			now:        1000,
			wantActive: false,
			wantDelete: [][KeyIDSize]byte{k1},
		},
		{
			name: "tie_on_activate_at_broken_deterministically_by_key_id",
			keys: []store.RelaySigningKey{
				{KeyID: k1, CreatedAt: 900, ActivateAt: 1000},
				{KeyID: k3, CreatedAt: 900, ActivateAt: 1000},
				{KeyID: k2, CreatedAt: 900, ActivateAt: 1000},
			},
			now:        1000,
			wantActive: true,
			wantID:     k3,
		},
		{
			name: "multiple_deletable_sorted_and_zero_key_ignored",
			keys: []store.RelaySigningKey{
				{KeyID: [KeyIDSize]byte{}, CreatedAt: 800, ActivateAt: 800},
				{KeyID: k4, CreatedAt: 900, ActivateAt: 900, RetiredAt: i64(950)},
				{KeyID: k2, CreatedAt: 900, ActivateAt: 900, VerifyUntil: i64(1000)},
				{KeyID: k3, CreatedAt: 900, ActivateAt: 950},
				{KeyID: k1, CreatedAt: 900, ActivateAt: 900, RetiredAt: i64(950)},
			},
			now:        1000,
			wantActive: true,
			wantID:     k3,
			wantDelete: [][KeyIDSize]byte{k1, k2, k4},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Select(tc.keys, tc.now)
			if got.HasActive != tc.wantActive {
				t.Fatalf("HasActive = %v, want %v", got.HasActive, tc.wantActive)
			}
			if got.SigningKeyID != tc.wantID {
				t.Fatalf("SigningKeyID = %x, want %x", got.SigningKeyID, tc.wantID)
			}
			if len(got.Deletable) != len(tc.wantDelete) {
				t.Fatalf("Deletable len = %d (%x), want %d (%x)", len(got.Deletable), got.Deletable, len(tc.wantDelete), tc.wantDelete)
			}
			for i := range tc.wantDelete {
				if got.Deletable[i] != tc.wantDelete[i] {
					t.Fatalf("Deletable[%d] = %x, want %x", i, got.Deletable[i], tc.wantDelete[i])
				}
			}
		})
	}
}

// AB-08 (ADR-240): the end of a key's signing time follows from its bound.
func TestAB08_SelectNeverReturnsToASupersededKey(t *testing.T) {
	const activated = int64(1_000)
	until := activated + store.RelayKeyVerifyOverlapSeconds
	keys := []store.RelaySigningKey{
		{KeyID: testKeyID(1), ActivateAt: 10, VerifyUntil: &until},
		{KeyID: testKeyID(2), ActivateAt: activated},
	}
	if sel := Select(keys, activated-1); !sel.HasActive || sel.SigningKeyID != testKeyID(1) {
		t.Fatalf("before the successor: %+v", sel)
	}
	keys[1].RetiredAt = i64(activated)
	for _, now := range []int64{activated, activated + 1, until - 1} {
		sel := Select(keys, now)
		if sel.HasActive {
			t.Fatalf("at %d: a superseded key signs: %+v", now, sel)
		}
		if len(sel.Deletable) != 1 || sel.Deletable[0] != testKeyID(2) {
			t.Fatalf("at %d: deletable = %v", now, sel.Deletable)
		}
	}
}
