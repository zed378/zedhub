//go:build !linux && !windows && !darwin

package identity

import (
	"context"
	"errors"
	"testing"
)

func TestAB10_IdentityUnsupportedFailsClosed(t *testing.T) {
	if _, err := OpenFileStore("unused"); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("unsupported open accepted")
	}
	s := &FileStore{}
	if _, err := s.Load(context.Background(), "unused"); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("unsupported load accepted")
	}
	if err := s.Save(context.Background(), Record{}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("unsupported save accepted")
	}
	if _, err := s.LoadPending(context.Background(), "unused", "unused"); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("unsupported pending load accepted")
	}
	if err := s.SavePending(context.Background(), Pending{}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("unsupported pending save accepted")
	}
	if err := s.RemovePending(context.Background(), Pending{}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("unsupported pending removal accepted")
	}
}
