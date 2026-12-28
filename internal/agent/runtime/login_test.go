package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

type loginPreparerFunc struct {
	prepareFunc
	login func(context.Context, string, string, bool) error
}

func (p loginPreparerFunc) PrepareLogin(ctx context.Context, url, network string, newCode bool) error {
	return p.login(ctx, url, network, newCode)
}

func TestManagedUpLogin_PreservesPendingAndState(t *testing.T) {
	const code = "ABCD-EFGH"
	want := &PendingError{
		Reason:             "login",
		UserCode:           code,
		LoginOrigin:        "https://controller.example",
		MachineFingerprint: "0123-4567-89ab-cdef-0123-4567-89ab-cdef",
		ExpiresAtUnix:      1800000000,
	}
	var gotURL, gotNet string
	var gotNewCode bool
	m := managedForTest(t, context.Background(), loginPreparerFunc{
		prepareFunc: func(context.Context, string, string, []byte) error { return nil },
		login: func(_ context.Context, url, network string, newCode bool) error {
			gotURL, gotNet, gotNewCode = url, network, newCode
			return fmt.Errorf("wrap canary: %w", want)
		},
	}, &fakeInstaller{}, &statusSession{})

	before := m.Snapshot()
	err := m.UpLogin(context.Background(), "https://controller.example", "11111111-1111-4111-8111-111111111111", true)
	var got *PendingError
	if !errors.As(err, &got) || *got != *want {
		t.Fatalf("UpLogin err = %v, want %+v", err, want)
	}
	if strings.Contains(err.Error(), "canary") || strings.Contains(err.Error(), code) {
		t.Fatalf("UpLogin leaked canary or code: %v", err)
	}
	if gotURL != "https://controller.example" || gotNet != "11111111-1111-4111-8111-111111111111" || !gotNewCode {
		t.Fatalf("unexpected inputs: %q %q %t", gotURL, gotNet, gotNewCode)
	}
	if after := m.Snapshot(); after != before {
		t.Fatalf("snapshot changed while pending: before=%+v after=%+v", before, after)
	}
	m.mu.Lock()
	retained := m.current
	m.mu.Unlock()
	if retained != nil {
		t.Fatal("pending error retained on m.current")
	}

	// AB-21: PendingError formatting and slog output never show UserCode.
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("pending", "err", got)
	for _, s := range []string{got.Error(), got.String(), got.GoString(), fmt.Sprintf("%+v", got), fmt.Sprintf("%#v", got), logs.String()} {
		if strings.Contains(s, code) {
			t.Fatalf("PendingError leaked code: %q", s)
		}
	}
}

func TestManagedUpLogin_UnsupportedPreparer(t *testing.T) {
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }), &fakeInstaller{}, &statusSession{})
	err := m.UpLogin(context.Background(), "", "", true)
	var coded interface{ LocalErrorCode() string }
	if !errors.As(err, &coded) || coded.LocalErrorCode() != "UNIMPLEMENTED" {
		t.Fatalf("unsupported UpLogin = %v, want UNIMPLEMENTED", err)
	}
}

func TestSanitizePreparationError_KeepsBusyAndUnimplemented(t *testing.T) {
	for _, code := range []string{"BUSY", "UNIMPLEMENTED"} {
		got := sanitizePreparationError(preparationError{code: code})
		var coded interface{ LocalErrorCode() string }
		if !errors.As(got, &coded) || coded.LocalErrorCode() != code {
			t.Fatalf("code %s lost: %v", code, got)
		}
	}
}
