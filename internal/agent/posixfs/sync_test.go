//go:build linux || darwin

package posixfs

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFullSyncFallback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fullErr  error
		syncErr  error
		fallback bool
		want     error
	}{
		{"full-sync", nil, unix.EIO, false, nil},
		{"not-supported", unix.ENOTSUP, nil, true, nil},
		{"invalid-operation", unix.EINVAL, nil, true, nil},
		{"not-ioctl", unix.ENOTTY, nil, true, nil},
		{"fallback-failed", unix.ENOTSUP, unix.EIO, true, unix.EIO},
		{"io-error", unix.EIO, nil, false, unix.EIO},
		{"permission", unix.EPERM, nil, false, unix.EPERM},
		{"bad-fd", unix.EBADF, nil, false, unix.EBADF},
		{"interrupted", unix.EINTR, nil, false, unix.EINTR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			err := syncWithFallback(func() error {
				calls = append(calls, "full")
				return tc.fullErr
			}, func() error {
				calls = append(calls, "fsync")
				return tc.syncErr
			})
			wantCalls := 1
			if tc.fallback {
				wantCalls++
			}
			if !errors.Is(err, tc.want) || len(calls) != wantCalls || calls[0] != "full" || tc.fallback && calls[1] != "fsync" {
				t.Fatalf("sync sequence %v: %v", calls, err)
			}
		})
	}
}
