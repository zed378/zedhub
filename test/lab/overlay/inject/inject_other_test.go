//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"
)

// P1-13 helpers must refuse unsupported host operations, never report a lab pass.
func TestUnsupportedLabOperations(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"tun", func() error { return sendTun(ctx, "unused", nil, 0) }},
		{"egress", func() error { return sendEgress(ctx, "unused", netip.Addr{}, nil, false) }},
		{"observe", func() error {
			return observePackets(ctx, "unused", "unused", 0, nil, "", "", "", time.Second, io.Discard)
		}},
		{"nft_status", func() error { return readNFTStatus(ctx, "unused", "unused", io.Discard) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); !errors.Is(err, errUnsupportedPlatform) {
				t.Fatalf("got %v; want unsupported platform", err)
			}
		})
	}
}
