//go:build !linux && !windows && !darwin

package bootstrap

import (
	"context"
	"errors"
	"testing"
)

func TestAB10_UnsupportedPlatform(t *testing.T) {
	if err := Run(context.Background(), Options{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error %v", err)
	}
}
