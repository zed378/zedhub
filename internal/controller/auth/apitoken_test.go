package auth

import (
	"fmt"
	"strings"
	"testing"
)

func TestAB16_APITokenForm(t *testing.T) {
	tok, err := NewAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	s := tok.EncodeAPI()
	if len(s) != 48 || !strings.HasPrefix(s, "zhat_") {
		t.Fatalf("a token has %d characters or a wrong prefix", len(s))
	}
	back, err := ParseAPIToken(s)
	if err != nil || back.APIHash() != tok.APIHash() {
		t.Fatalf("parse: %v", err)
	}
	if tok.APIHash() == tok.Hash() {
		t.Fatal("an API token and a session token have the same hash")
	}
	if _, err := ParseAPIToken(tok.Encode()); err == nil {
		t.Fatal("a session token passes as an API token")
	}
	if _, err := ParseToken(s); err == nil {
		t.Fatal("an API token passes as a session token")
	}
	if out := fmt.Sprintf("%v %+v %#v %s", tok, tok, struct{ T Token }{tok}, back); strings.Contains(out, s[5:]) {
		t.Fatal("a format verb shows the token")
	}
}

// FuzzAPIToken checks that no token has two spellings (hard rule 9).
func FuzzAPIToken(f *testing.F) {
	f.Add("zhat_" + strings.Repeat("A", 43))
	f.Add("zhat_" + strings.Repeat("A", 42) + "B")
	f.Add("ZHAT_" + strings.Repeat("A", 43))
	f.Add("zhat_")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if tok, err := ParseAPIToken(s); err == nil && tok.EncodeAPI() != s {
			t.Fatal("a second spelling was accepted")
		}
	})
}
