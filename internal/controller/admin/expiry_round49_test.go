package admin

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
)

type expiryGuard struct {
	HostGuard
	called bool
	err    error
}

func (g *expiryGuard) LoadPepper(_, _ string) (pepper.Secret, error) {
	g.called = true
	return pepper.Secret{}, g.err
}

func TestPreAuthKeyExpiryWholeSecondBoundary(t *testing.T) {
	// P1-05/AB-01: reject invalid lifetimes before loading secrets or issuing
	// credentials; whole-second storage must not make validity clock-dependent.
	for _, tc := range []struct {
		expiry string
		valid  bool
	}{
		{expiry: "-1s"},
		{expiry: "0s"},
		{expiry: "1ns"},
		{expiry: "500ms"},
		{expiry: "999999999ns"},
		{expiry: "1s", valid: true},
		{expiry: "24h", valid: true},
		{expiry: "24h1ns"},
	} {
		t.Run(tc.expiry, func(t *testing.T) {
			stop := errors.New("stop before credential issuance")
			guard := &expiryGuard{err: stop}
			var output bytes.Buffer
			err := runPreAuthKeyCreate(context.Background(), []string{
				"--network", "test-network", "--expiry", tc.expiry,
			}, &output, Options{HostGuard: guard})
			want := error(store.ErrInvalidInput)
			if tc.valid {
				want = stop
			}
			if !errors.Is(err, want) || guard.called != tc.valid {
				t.Fatalf("error=%v, loaded pepper=%t; want error=%v, loaded pepper=%t", err, guard.called, want, tc.valid)
			}
			if output.Len() != 0 {
				t.Fatal("validation emitted credential output")
			}
		})
	}
}
