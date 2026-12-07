package wg

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"testing"
)

// AB-21: even a classified dependency failure may wrap secret UAPI input.
func TestAB21_WGErrorCategoriesDiscardRawInput(t *testing.T) {
	const canary = "synthetic-u325-secret-route.invalid"
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"not-found", fmt.Errorf("private_key=%s: %w", canary, os.ErrNotExist), os.ErrNotExist},
		{"path-not-found", &os.PathError{Op: "open", Path: canary, Err: syscall.ENOENT}, os.ErrNotExist},
		{"joined-not-found", errors.Join(os.ErrNotExist, errors.New(canary)), os.ErrNotExist},
		{"permission", fmt.Errorf("cookie=%s: %w", canary, syscall.EPERM), syscall.EPERM},
		{"parser", errors.New("invalid private_key=" + canary), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := safeWGError(tc.err)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatal("dependency failure lost its error category")
			}
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
				if strings.Contains(fmt.Sprintf(verb, err), canary) {
					t.Fatal("dependency error exposed synthetic canary")
				}
			}
			var output bytes.Buffer
			slog.New(slog.NewTextHandler(&output, nil)).Error("operation failed", "error", err)
			if strings.Contains(output.String(), canary) {
				t.Fatal("dependency error log exposed synthetic canary")
			}
		})
	}
	if safeWGError(nil) != nil {
		t.Fatal("successful dependency call became an error")
	}
}

// AB-21: direct and nested diagnostic encodings must never reveal key bytes.
func TestAB21_PrivateKeyDiagnosticEncodings(t *testing.T) {
	var raw [KeySize]byte
	copy(raw[:], "synthetic-u325-private-key-canary")
	key, err := NewPrivateKey(raw)
	if err != nil {
		t.Fatal("synthetic key rejected")
	}
	encodings := []string{
		string(raw[:]), hex.EncodeToString(raw[:]), strings.ToUpper(hex.EncodeToString(raw[:])),
		base64.StdEncoding.EncodeToString(raw[:]), fmt.Sprintf("%v", raw),
	}
	assertSafe := func(output string) {
		t.Helper()
		for _, secret := range encodings {
			if strings.Contains(output, secret) {
				t.Fatal("private key diagnostic exposed synthetic canary")
			}
		}
	}
	for _, value := range []any{key, &key, struct{ Key PrivateKey }{key}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
			assertSafe(fmt.Sprintf(verb, value))
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal("diagnostic JSON encoding failed")
		}
		assertSafe(string(encoded))
		var output bytes.Buffer
		slog.New(slog.NewJSONHandler(&output, nil)).Info("diagnostic", "key", value)
		assertSafe(output.String())
	}
}
