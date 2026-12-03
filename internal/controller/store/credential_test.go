package store_test

import (
	"crypto/rand"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestPreAuthVerifierMaterial(t *testing.T) {
	var pepper, wrongPepper [32]byte
	if _, err := rand.Read(pepper[:]); err != nil {
		t.Fatalf("rand pepper: %v", err)
	}
	if _, err := rand.Read(wrongPepper[:]); err != nil {
		t.Fatalf("rand wrong pepper: %v", err)
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatalf("rand token: %v", err)
	}

	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token)
	if err != nil {
		t.Fatalf("NewPreAuthVerifierMaterial failed: %v", err)
	}

	if !store.VerifyPreAuthToken(pepper, store.PreAuthVerifierVersionV1, salt, tag, verifier, token) {
		t.Fatal("VerifyPreAuthToken rejected valid token")
	}
	if store.VerifyPreAuthToken(wrongPepper, store.PreAuthVerifierVersionV1, salt, tag, verifier, token) {
		t.Fatal("VerifyPreAuthToken accepted wrong pepper")
	}
	if store.VerifyPreAuthToken(pepper, 2, salt, tag, verifier, token) {
		t.Fatal("VerifyPreAuthToken accepted unsupported version")
	}

	wrongSalt := salt
	wrongSalt[0] ^= 0xff
	if store.VerifyPreAuthToken(pepper, store.PreAuthVerifierVersionV1, wrongSalt, tag, verifier, token) {
		t.Fatal("VerifyPreAuthToken accepted altered salt")
	}

	wrongToken := append([]byte(nil), token...)
	wrongToken[0] ^= 0xff
	if store.VerifyPreAuthToken(pepper, store.PreAuthVerifierVersionV1, salt, tag, verifier, wrongToken) {
		t.Fatal("VerifyPreAuthToken accepted altered token")
	}
	if store.VerifyPreAuthToken(pepper, store.PreAuthVerifierVersionV1, salt, tag, verifier, nil) {
		t.Fatal("VerifyPreAuthToken accepted empty token")
	}
}
