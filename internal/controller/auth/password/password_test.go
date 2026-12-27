package password

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const testPrefix = "$argon2id$v=19$m=65536,t=3,p=1$"

func syntheticPHC() string {
	enc := base64.RawStdEncoding
	return testPrefix + enc.EncodeToString(make([]byte, saltBytes)) + "$" + enc.EncodeToString(make([]byte, hashBytes))
}

func TestRoundTrip(t *testing.T) {
	h, err := New()
	if err != nil {
		t.Fatal("could not initialize hasher")
	}
	p := bytes.Repeat([]byte("é"), minBytes/2)
	phc, err := h.Hash(t.Context(), p)
	if err != nil || !strings.HasPrefix(phc, testPrefix) || strings.ContainsAny(phc[len(testPrefix):], "=\r\n") {
		t.Fatal("unexpected stored form")
	}
	if ok, err := h.Verify(t.Context(), p, phc); err != nil || !ok {
		t.Fatal("password did not round trip")
	}
	if ok, err := h.Verify(t.Context(), bytes.Repeat([]byte{'x'}, minBytes), phc); err != nil || ok {
		t.Fatal("wrong password was not a clean mismatch")
	}
	if _, _, err := parsePHC(*h.dummy); err != nil || *h.dummy == phc {
		t.Fatal("missing independent dummy verifier")
	}
}

func TestPolicy(t *testing.T) {
	for _, p := range [][]byte{bytes.Repeat([]byte{' '}, minBytes), bytes.Repeat([]byte{'x'}, maxBytes)} {
		if CheckPolicy(p) != nil {
			t.Fatal("valid boundary refused")
		}
	}
	h := newHasher()
	h.evaluate = func(_, _ []byte) []byte {
		t.Fatal("evaluated rejected input")
		return nil
	}
	valid := strings.Repeat("x", minBytes)
	long := strings.Repeat("x", maxBytes+1)
	for _, p := range []string{"", valid[1:], long, valid + "\x00", valid + "\n", valid + "\x7f", valid + "\u0085", valid + "\xff"} {
		if CheckPolicy([]byte(p)) != ErrPolicy {
			t.Fatal("policy accepted invalid input")
		}
		if phc, err := h.Hash(t.Context(), []byte(p)); phc != "" || err != ErrPolicy {
			t.Fatal("Hash skipped policy")
		}
	}
	if ok, err := h.Verify(t.Context(), []byte(long), ""); err != nil || ok {
		t.Fatal("oversized input reached parsing")
	}
}

func TestMalformedPHC(t *testing.T) {
	h := newHasher()
	h.evaluate = func(_, _ []byte) []byte {
		t.Fatal("evaluated malformed verifier")
		return nil
	}
	valid := syntheticPHC()
	salt, hash, _ := strings.Cut(valid[len(testPrefix):], "$")
	for name, phc := range map[string]string{
		"empty":          "",
		"too long":       strings.Repeat("x", maxPHCBytes+1),
		"leading text":   " " + valid,
		"missing dollar": valid[1:],
		"algorithm":      strings.ReplaceAll(valid, "argon2id", "argon2i"),
		"version":        strings.ReplaceAll(valid, "v=19", "v=16"),
		"no version":     strings.ReplaceAll(valid, "v=19$", ""),
		"more memory":    strings.ReplaceAll(valid, "65536", "4294967295"),
		"less memory":    strings.ReplaceAll(valid, "65536", "32768"),
		"passes":         strings.ReplaceAll(valid, "t=3", "t=2"),
		"lanes":          strings.ReplaceAll(valid, "p=1", "p=2"),
		"leading zero":   strings.ReplaceAll(valid, "p=1", "p=01"),
		"reordered":      strings.ReplaceAll(valid, "t=3,p=1", "p=1,t=3"),
		"extra param":    strings.ReplaceAll(valid, "p=1", "p=1,x=1"),
		"duplicate":      strings.ReplaceAll(valid, "p=1", "p=1,p=1"),
		"no separator":   testPrefix + salt + hash,
		"no salt":        testPrefix + "$" + hash,
		"no hash":        testPrefix + salt + "$",
		"extra field":    valid + "$",
		"short salt":     testPrefix + salt[1:] + "$" + hash,
		"long salt":      testPrefix + salt + "A$" + hash,
		"short hash":     valid[:len(valid)-1],
		"long hash":      valid + "A",
		"padded salt":    testPrefix + salt + "==$" + hash,
		"padded hash":    valid + "=",
		"salt alphabet":  testPrefix + "_" + salt[1:] + "$" + hash,
		"hash alphabet":  testPrefix + salt + "$-" + hash[1:],
		"salt tail bits": testPrefix + salt[:len(salt)-1] + "B$" + hash,
		"hash tail bits": valid[:len(valid)-1] + "B",
		"salt newline":   testPrefix + "\n" + salt + "$" + hash,
		"hash newline":   valid + "\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			if ok, err := h.Verify(t.Context(), nil, phc); ok || err != ErrMalformedHash {
				t.Fatal("malformed verifier was not rejected")
			}
		})
	}
}

func TestAB25_PasswordWorkIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHasher()
		phc := syntheticPHC()
		h.dummy = &phc
		release := make(chan struct{})
		defer close(release)
		calls := make(chan struct{}, maxActive+maxWaiting+1)
		h.evaluate = func(_, _ []byte) []byte {
			calls <- struct{}{}
			<-release
			return make([]byte, hashBytes)
		}
		active := make(chan error, maxActive)
		go func() {
			_, err := h.Hash(t.Context(), bytes.Repeat([]byte{'x'}, minBytes))
			active <- err
		}()
		go func() { active <- h.VerifyUnknown(t.Context(), nil) }()
		synctest.Wait()
		if len(calls) != maxActive {
			t.Fatal("expected both slots occupied")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		waiting := make(chan error, maxWaiting)
		for range maxWaiting {
			go func() {
				_, err := h.Verify(ctx, nil, phc)
				waiting <- err
			}()
		}
		synctest.Wait()
		start := time.Now()
		if err := h.VerifyUnknown(t.Context(), nil); err != ErrBusy || time.Since(start) != 0 || len(waiting) != 0 || len(calls) != maxActive {
			t.Fatal("excess work was not refused immediately")
		}
		cancel()
		for range maxWaiting {
			if <-waiting != context.Canceled {
				t.Fatal("waiting caller missed cancellation")
			}
		}
		if err := h.VerifyUnknown(t.Context(), nil); err != ErrBusy || time.Since(start) != maxWait {
			t.Fatal("queue did not time out at the deadline")
		}
		for range maxActive {
			release <- struct{}{}
			if <-active != nil {
				t.Fatal("active evaluation failed")
			}
		}
	})
}

func TestCancellationAndPanicRelease(t *testing.T) {
	h := newHasher()
	h.evaluate = func(_, _ []byte) []byte { panic("synthetic failure") }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, err := h.Verify(ctx, nil, syntheticPHC()); ok || err != context.Canceled {
		t.Fatal("started canceled work")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected evaluator panic")
			}
		}()
		_, _ = h.Verify(t.Context(), nil, syntheticPHC())
	}()
	if len(h.slots) != 0 {
		t.Fatal("panic leaked a slot")
	}
}

func TestAB21_Redaction(t *testing.T) {
	h := newHasher()
	marker := strings.Repeat("synthetic", minBytes)
	h.dummy = &marker
	_, policyErr := h.Hash(t.Context(), []byte(marker+"\x00"))
	_, parseErr := h.Verify(t.Context(), []byte(marker), marker)
	for _, v := range []any{h, *h, struct{ h Hasher }{*h}, policyErr, parseErr, ErrBusy} {
		for _, format := range []string{"%s", "%+v", "%#v", "%q", "%x", "%d"} {
			out := fmt.Sprintf(format, v)
			if strings.Contains(out, marker) || strings.Contains(out, hex.EncodeToString([]byte(marker))) {
				t.Fatal("secret in diagnostics")
			}
		}
	}
}

func FuzzParsePHC(f *testing.F) {
	f.Add(syntheticPHC())
	f.Add("")
	f.Add(strings.Repeat("x", maxPHCBytes+1))
	f.Fuzz(func(t *testing.T, phc string) {
		salt, hash, err := parsePHC(phc)
		if err != nil {
			if err != ErrMalformedHash {
				t.Fatal("unexpected parser error")
			}
			return
		}
		enc := base64.RawStdEncoding
		if len(salt) != saltBytes || len(hash) != hashBytes || phc != testPrefix+enc.EncodeToString(salt)+"$"+enc.EncodeToString(hash) {
			t.Fatal("accepted noncanonical verifier")
		}
	})
}
