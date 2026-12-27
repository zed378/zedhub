package totp

import (
	"bytes"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

func rfc6238TestSecret() (Secret, [SecretSize]byte) {
	var raw [SecretSize]byte
	copy(raw[:], "12345678901234567890")
	return fromBytes(raw), raw
}

func TestAB25_RFC6238SHA1Vectors(t *testing.T) {
	secret, _ := rfc6238TestSecret()

	// RFC 6238 Appendix B SHA-1 vectors carry 8 digits; verify the last 6 digits.
	vectors := []struct {
		name string
		unix int64
		step int64
		want string
	}{
		{name: "1970-01-01 00:00:59", unix: 59, step: 1, want: "287082"},
		{name: "2005-03-18 01:58:29", unix: 1111111109, step: 37037036, want: "081804"},
		{name: "2005-03-18 01:58:31", unix: 1111111111, step: 37037037, want: "050471"},
		{name: "2009-02-13 23:31:30", unix: 1234567890, step: 41152263, want: "005924"},
		{name: "2033-05-18 03:33:20", unix: 2000000000, step: 66666666, want: "279037"},
		{name: "2603-10-11 11:33:20", unix: 20000000000, step: 666666666, want: "353130"},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			step, ok := Match(secret, tc.want, time.Unix(tc.unix, 0))
			if !ok {
				t.Fatalf("Match(%d) failed for RFC vector %s", tc.unix, tc.want)
			}
			if step != tc.step {
				t.Fatalf("Match(%d) step = %d, want %d", tc.unix, step, tc.step)
			}
		})
	}
}

func TestAB25_MatchWindowEdges(t *testing.T) {
	secret, raw := rfc6238TestSecret()
	const baseStep = int64(41152263) // unix 1234567890..1234567919
	now := time.Unix(baseStep*PeriodSeconds, 0)

	prev2 := codeAtStep(raw, uint64(baseStep-2))
	prev1 := codeAtStep(raw, uint64(baseStep-1))
	curr := codeAtStep(raw, uint64(baseStep))
	next1 := codeAtStep(raw, uint64(baseStep+1))
	next2 := codeAtStep(raw, uint64(baseStep+2))

	if step, ok := Match(secret, string(prev1[:]), now); !ok || (step != baseStep-1 && curr != prev1 && next1 != prev1) {
		t.Fatalf("now-1 code: got (%d, %v), want step %d", step, ok, baseStep-1)
	}
	if step, ok := Match(secret, string(curr[:]), now); !ok || (step != baseStep && next1 != curr) {
		t.Fatalf("now code: got (%d, %v), want step %d", step, ok, baseStep)
	}
	if step, ok := Match(secret, string(next1[:]), now); !ok || step != baseStep+1 {
		t.Fatalf("now+1 code: got (%d, %v), want step %d", step, ok, baseStep+1)
	}
	if prev2 != prev1 && prev2 != curr && prev2 != next1 {
		if step, ok := Match(secret, string(prev2[:]), now); ok {
			t.Fatalf("now-2 code unexpectedly matched step %d", step)
		}
	}
	if next2 != prev1 && next2 != curr && next2 != next1 {
		if step, ok := Match(secret, string(next2[:]), now); ok {
			t.Fatalf("now+2 code unexpectedly matched step %d", step)
		}
	}

	// Last nanosecond of baseStep stays in baseStep.
	endOfStep := time.Unix(baseStep*PeriodSeconds+PeriodSeconds-1, 999_999_999)
	if step, ok := Match(secret, string(prev1[:]), endOfStep); !ok || (step != baseStep-1 && curr != prev1 && next1 != prev1) {
		t.Fatalf("end of step now-1 code: got (%d, %v), want step %d", step, ok, baseStep-1)
	}

	// First nanosecond of baseStep+1 advances the window by one step.
	startNext := time.Unix((baseStep+1)*PeriodSeconds, 0)
	if prev1 != curr && prev1 != next1 && prev1 != next2 {
		if step, ok := Match(secret, string(prev1[:]), startNext); ok {
			t.Fatalf("after boundary old now-1 code unexpectedly matched step %d", step)
		}
	}
	if step, ok := Match(secret, string(next2[:]), startNext); !ok || step != baseStep+2 {
		t.Fatalf("after boundary now+1 code: got (%d, %v), want step %d", step, ok, baseStep+2)
	}

	// At Unix epoch 0, step -1 is before 1970 and must not be accepted, while steps 0 and 1 match.
	step0 := codeAtStep(raw, 0)
	step1 := codeAtStep(raw, 1)
	epoch := time.Unix(0, 0)
	if step, ok := Match(secret, string(step0[:]), epoch); !ok || (step != 0 && step1 != step0) {
		t.Fatalf("epoch step 0: got (%d, %v), want (0, true)", step, ok)
	}
	if step, ok := Match(secret, string(step1[:]), epoch); !ok || step != 1 {
		t.Fatalf("epoch step 1: got (%d, %v), want (1, true)", step, ok)
	}
}

func TestAB25_MatchBefore1970AndUninitialized(t *testing.T) {
	secret, raw := rfc6238TestSecret()
	step0Bytes := codeAtStep(raw, 0)
	step0 := string(step0Bytes[:])

	preEpochTimes := []time.Time{
		time.Unix(-1, 0),
		time.Unix(-1, 999_999_999),
		time.Unix(-30, 0),
		time.Date(1969, 12, 31, 23, 59, 59, 0, time.UTC),
	}
	for _, ts := range preEpochTimes {
		if step, ok := Match(secret, step0, ts); ok {
			t.Fatalf("Match(%v) matched step %d before 1970", ts, step)
		}
	}

	var empty Secret
	if step, ok := Match(empty, step0, time.Unix(0, 0)); ok || step != 0 {
		t.Fatalf("Match(uninitialised) = (%d, %v), want (0, false)", step, ok)
	}
}

func TestAB25_MatchBadCodes(t *testing.T) {
	secret, _ := rfc6238TestSecret()
	now := time.Unix(1234567890, 0)

	cases := []struct {
		name string
		code string
	}{
		{name: "empty", code: ""},
		{name: "five digits", code: "00592"},
		{name: "seven digits", code: "0059240"},
		{name: "leading space", code: " 05924"},
		{name: "trailing space", code: "00592 "},
		{name: "internal space", code: "005 924"},
		{name: "hyphen", code: "005-924"},
		{name: "plus sign", code: "+05924"},
		{name: "minus sign", code: "-05924"},
		{name: "lowercase letter", code: "00592a"},
		{name: "uppercase letter", code: "00592A"},
		{name: "newline", code: "00592\n"},
		{name: "nul byte", code: "00592\x00"},
		{name: "arabic-indic digits", code: "٠٠٥٩٢٤"},
		{name: "fullwidth digits", code: "００５９２４"},
		{name: "oversized", code: strings.Repeat("1", 100)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if step, ok := Match(secret, tc.code, now); ok || step != 0 {
				t.Fatalf("Match(%q) = (%d, %v), want (0, false)", tc.code, step, ok)
			}
		})
	}
}

func TestAB25_NewSecretBase32AndURI(t *testing.T) {
	s1, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	s2, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}

	b1 := s1.Base32()
	b2 := s2.Base32()
	if len(b1) != 32 || len(b2) != 32 {
		t.Fatalf("unexpected base32 length: %d, %d", len(b1), len(b2))
	}
	if strings.Contains(b1, "=") {
		t.Fatalf("base32 must be unpadded: %q", b1)
	}
	if b1 == b2 {
		t.Fatalf("two generated secrets matched")
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(b1)
	if err != nil || len(decoded) != SecretSize {
		t.Fatalf("base32 decode failed: len=%d err=%v", len(decoded), err)
	}

	wantSimple := "otpauth://totp/Zedhub:alice?secret=" + b1 + "&issuer=Zedhub&algorithm=SHA1&digits=6&period=30"
	if got := s1.URI("alice"); got != wantSimple {
		t.Fatalf("URI(alice) = %q, want %q", got, wantSimple)
	}

	usernames := []string{
		"alice@example.com",
		"alice smith",
		"alice/bob?x=1#y",
		"alice%20bob",
		"alice&bob",
		"alice:bob",
	}
	for _, user := range usernames {
		rawURI := s1.URI(user)
		u, err := url.Parse(rawURI)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", rawURI, err)
		}
		if u.Scheme != "otpauth" || u.Host != "totp" {
			t.Fatalf("unexpected scheme/host in %q", rawURI)
		}
		if u.Path != "/Zedhub:"+user {
			t.Fatalf("URI(%q) path = %q, want %q", user, u.Path, "/Zedhub:"+user)
		}
		if u.Fragment != "" {
			t.Fatalf("URI(%q) injected fragment %q", user, u.Fragment)
		}
		q := u.Query()
		if q.Get("secret") != b1 || q.Get("issuer") != "Zedhub" || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
			t.Fatalf("URI(%q) unexpected query %v", user, q)
		}
	}

	var empty Secret
	if got := empty.Base32(); got != "" {
		t.Fatalf("empty.Base32() = %q, want empty", got)
	}
	if got := empty.URI("alice"); got != "" {
		t.Fatalf("empty.URI(alice) = %q, want empty", got)
	}
}

func TestAB21_SecretRedaction(t *testing.T) {
	var raw [SecretSize]byte
	copy(raw[:], "SYNTH_TOTP_012345678")
	s := fromBytes(raw)
	b32 := s.Base32()
	hexLower := hex.EncodeToString(raw[:])
	hexUpper := strings.ToUpper(hexLower)

	type wrapper struct {
		s Secret
	}
	w := wrapper{s: s}

	var textBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("totp test", "secret", s)
	var jsonBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("totp test", "secret", s)

	outputs := []string{
		fmt.Sprintf("%v", s),
		fmt.Sprintf("%+v", s),
		fmt.Sprintf("%#v", s),
		fmt.Sprintf("%s", s),
		fmt.Sprintf("%x", s),
		fmt.Sprintf("%v", &s),
		fmt.Sprintf("%+v", w),
		fmt.Sprintf("%#v", w),
		textBuf.String(),
		jsonBuf.String(),
	}

	leaks := []string{"SYNTH_TOTP", "012345678", b32, hexLower, hexUpper}
	for _, out := range outputs {
		for _, leak := range leaks {
			if strings.Contains(out, leak) {
				t.Fatalf("secret leaked (%q) in output %q", leak, out)
			}
		}
	}
}

func FuzzMatchCode(f *testing.F) {
	secret, raw := rfc6238TestSecret()
	code := codeAtStep(raw, 41152263)
	valid := string(code[:])

	f.Add(valid, int64(1234567890))
	f.Add("", int64(1234567890))
	f.Add("12345", int64(1234567890))
	f.Add("1234567", int64(1234567890))
	f.Add("12345a", int64(1234567890))
	f.Add("12 345", int64(1234567890))
	f.Add("+12345", int64(1234567890))
	f.Add("٠٠٥٩٢٤", int64(1234567890))
	f.Add(valid, int64(-1))
	f.Add(valid, int64(0))

	f.Fuzz(func(t *testing.T, code string, unix int64) {
		now := time.Unix(unix, 0)
		step, ok := Match(secret, code, now)
		if !ok {
			return
		}
		if unix < 0 {
			t.Fatalf("matched before 1970: unix=%d step=%d", unix, step)
		}
		if len(code) != Digits {
			t.Fatalf("matched code with invalid length: %d", len(code))
		}
		for i := 0; i < len(code); i++ {
			if code[i] < '0' || code[i] > '9' {
				t.Fatalf("matched non-ASCII-digit code: %q", code)
			}
		}
		currentStep := unix / PeriodSeconds
		if step < 0 {
			t.Fatalf("matched negative step: %d", step)
		}
		if currentStep >= stepSkew && step < currentStep-stepSkew {
			t.Fatalf("step %d below window for currentStep %d", step, currentStep)
		}
		if step > currentStep+stepSkew {
			t.Fatalf("step %d above window for currentStep %d", step, currentStep)
		}
		expected := codeAtStep(raw, uint64(step))
		if string(expected[:]) != code {
			t.Fatalf("step %d produced %q, matched %q", step, string(expected[:]), code)
		}
	})
}
