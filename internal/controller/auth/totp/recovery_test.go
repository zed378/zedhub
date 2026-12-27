package totp

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB25_RecoveryCodeFormatAndVerifier(t *testing.T) {
	codes, verifiers, err := NewRecoveryCodes()
	if err != nil {
		t.Fatalf("NewRecoveryCodes: %v", err)
	}
	if len(codes) != store.RecoveryCodeCount || len(verifiers) != store.RecoveryCodeCount {
		t.Fatalf("got %d codes and %d verifiers, want %d", len(codes), len(verifiers), store.RecoveryCodeCount)
	}

	seenCodes := make(map[string]struct{}, len(codes))
	seenIDs := make(map[store.ID]struct{}, len(verifiers))
	seenSalts := make(map[[recoveryCodeSaltLen]byte]struct{}, len(verifiers))

	for i, code := range codes {
		if len(code) != 19 {
			t.Fatalf("code %d length = %d, want 19", i, len(code))
		}
		if code[4] != '-' || code[9] != '-' || code[14] != '-' {
			t.Fatalf("code %d bad group separators: %q", i, code)
		}
		if _, dup := seenCodes[code]; dup {
			t.Fatalf("duplicate code generated at %d", i)
		}
		seenCodes[code] = struct{}{}

		v := verifiers[i]
		if v.CodeID.IsZero() {
			t.Fatalf("verifier %d has zero CodeID", i)
		}
		if _, dup := seenIDs[v.CodeID]; dup {
			t.Fatalf("duplicate CodeID at %d", i)
		}
		seenIDs[v.CodeID] = struct{}{}
		if _, dup := seenSalts[v.Salt]; dup {
			t.Fatalf("duplicate salt at %d", i)
		}
		seenSalts[v.Salt] = struct{}{}

		norm, ok := normalizeRecoveryCode(code)
		if !ok {
			t.Fatalf("normalizeRecoveryCode rejected generated code %d", i)
		}
		var buf [recoveryCodeSaltLen + RecoveryCodeNormalizedLen]byte
		copy(buf[:recoveryCodeSaltLen], v.Salt[:])
		copy(buf[recoveryCodeSaltLen:], norm[:])
		if got := sha256.Sum256(buf[:]); got != v.Verifier {
			t.Fatalf("verifier %d does not match SHA-256(salt || normalized)", i)
		}
	}
}

func TestAB25_RecoveryCodesRoundTrip(t *testing.T) {
	codes, verifiers, err := NewRecoveryCodes()
	if err != nil {
		t.Fatalf("NewRecoveryCodes: %v", err)
	}

	for i, code := range codes {
		id, ok := MatchRecoveryCode(code, verifiers)
		if !ok || id != verifiers[i].CodeID {
			t.Fatalf("exact match %d: got (%s, %v), want %s", i, id, ok, verifiers[i].CodeID)
		}

		variants := []string{
			strings.ToLower(code),
			strings.ReplaceAll(code, "-", " "),
			strings.ReplaceAll(code, "-", ""),
			"  " + strings.ToLower(strings.ReplaceAll(code, "-", " - ")) + "  ",
			strings.Repeat(" ", MaxRecoveryCodeInputLen-len(code)) + code,
		}
		for _, variant := range variants {
			gotID, gotOK := MatchRecoveryCode(variant, verifiers)
			if !gotOK || gotID != verifiers[i].CodeID {
				t.Fatalf("variant %q match %d: got (%s, %v), want %s", variant, i, gotID, gotOK, verifiers[i].CodeID)
			}
		}
	}

	// Empty unused list never matches.
	if id, ok := MatchRecoveryCode(codes[0], nil); ok || !id.IsZero() {
		t.Fatalf("empty unused slice matched: (%s, %v)", id, ok)
	}

	// A code not in the unused slice must not match.
	otherCodes, _, err := NewRecoveryCodes()
	if err != nil {
		t.Fatalf("NewRecoveryCodes: %v", err)
	}
	if id, ok := MatchRecoveryCode(otherCodes[0], verifiers); ok || !id.IsZero() {
		t.Fatalf("foreign code matched: (%s, %v)", id, ok)
	}
}

func TestAB25_RecoveryCodesBadInput(t *testing.T) {
	codes, verifiers, err := NewRecoveryCodes()
	if err != nil {
		t.Fatalf("NewRecoveryCodes: %v", err)
	}
	valid := codes[0]

	cases := []struct {
		name  string
		input string
	}{
		{name: "empty", input: ""},
		{name: "too short", input: valid[:len(valid)-1]},
		{name: "too long", input: valid + "A"},
		{name: "digit 0", input: "0BCD-EFGH-IJKL-MNOP"},
		{name: "digit 1", input: "1BCD-EFGH-IJKL-MNOP"},
		{name: "digit 8", input: "8BCD-EFGH-IJKL-MNOP"},
		{name: "digit 9", input: "9BCD-EFGH-IJKL-MNOP"},
		{name: "padding equals", input: "ABCD-EFGH-IJKL-MNO="},
		{name: "underscore", input: "ABCD_EFGH_IJKL_MNOP"},
		{name: "tab", input: "ABCD\tEFGH\tIJKL\tMNOP"},
		{name: "newline", input: "ABCD\nEFGH\nIJKL\nMNOP"},
		{name: "non-ascii kelvin sign", input: "\u212aBCD-EFGH-IJKL-MNOP"},
		{name: "spaces over limit", input: strings.Repeat(" ", MaxRecoveryCodeInputLen+1)},
		{name: "valid padded over limit", input: strings.Repeat(" ", MaxRecoveryCodeInputLen-len(valid)+1) + valid},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if id, ok := MatchRecoveryCode(tc.input, verifiers); ok || !id.IsZero() {
				t.Fatalf("MatchRecoveryCode(%q) = (%s, %v), want zero and false", tc.input, id, ok)
			}
		})
	}
}

func FuzzMatchRecoveryCode(f *testing.F) {
	codes, verifiers, err := NewRecoveryCodes()
	if err != nil {
		f.Fatalf("NewRecoveryCodes: %v", err)
	}
	known := make(map[store.ID]struct{}, len(verifiers))
	for _, v := range verifiers {
		known[v.CodeID] = struct{}{}
	}

	f.Add(codes[0])
	f.Add(strings.ToLower(strings.ReplaceAll(codes[0], "-", " ")))
	f.Add("")
	f.Add("ABCD-EFGH-IJKL-MNO")
	f.Add("ABCD-EFGH-IJKL-MNOPQ")
	f.Add("0189-ABCD-EFGH-IJKL")
	f.Add("ABCD-EFGH-IJKL-MNO=")
	f.Add("\u212aBCD-EFGH-IJKL-MNOP")
	f.Add(strings.Repeat(" ", MaxRecoveryCodeInputLen+1))

	f.Fuzz(func(t *testing.T, input string) {
		id, ok := MatchRecoveryCode(input, verifiers)
		if !ok {
			if !id.IsZero() {
				t.Fatalf("non-match returned non-zero id %s", id)
			}
			return
		}
		if len(input) > MaxRecoveryCodeInputLen {
			t.Fatalf("input longer than %d bytes matched", MaxRecoveryCodeInputLen)
		}
		if _, exists := known[id]; !exists {
			t.Fatalf("matched unknown id %s", id)
		}
		if _, normOK := normalizeRecoveryCode(input); !normOK {
			t.Fatalf("matched input failed normalization")
		}
	})
}
