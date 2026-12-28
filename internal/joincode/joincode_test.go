package joincode

import (
	"regexp"
	"strings"
	"testing"
)

func TestNewAndParse(t *testing.T) {
	form := regexp.MustCompile(`\A[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}\z`)
	seen := map[string]bool{}
	for range 500 {
		code, err := New()
		if err != nil || !form.MatchString(code) || len(code) != Length || !IsCanonical(code) || seen[code] {
			t.Fatalf("code %q, %v", code, err)
		}
		seen[code] = true
	}
	for in, want := range map[string]string{
		"ABCD-2345": "ABCD-2345", "abcd2345": "ABCD-2345", " ab cd - 23 45 ": "ABCD-2345",
		"": "", "ABCD-234": "", "ABCD-23456": "", "ABCD-234O": "", "ABCD-2341": "", "ABCD_2345": "", "ABCD-234\u00c9": "",
		"ABCD-2345" + strings.Repeat(" ", 40): "",
	} {
		if got, err := Parse(in); got != want || (err == nil) != (want != "") {
			t.Errorf("Parse(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	if IsCanonical("abcd-2345") || IsCanonical("ABCD2345") {
		t.Error("a form that New does not make is canonical")
	}
}

func TestMACAndFingerprint(t *testing.T) {
	a := MAC([32]byte{1}, "ABCD-2345")
	if a == MAC([32]byte{2}, "ABCD-2345") || a == MAC([32]byte{1}, "ABCD-2346") {
		t.Error("the MAC does not depend on the pepper and the code")
	}
	f := Fingerprint([32]byte{1})
	if !regexp.MustCompile(`\A([0-9a-f]{4}-){7}[0-9a-f]{4}\z`).MatchString(f) || f == Fingerprint([32]byte{2}) {
		t.Errorf("fingerprint %q", f)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("ABCD-2345")
	f.Add("ab cd-23 45")
	f.Fuzz(func(t *testing.T, s string) {
		if code, err := Parse(s); err == nil && !IsCanonical(code) {
			t.Fatalf("Parse(%q) = %q", s, code)
		}
	})
}
