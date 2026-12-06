//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"time"
)

var errUnsupportedPlatform = errors.New("labinject packet and nftables inspection require Linux")

func sendTun(_ context.Context, _ string, _ []byte, _ int) error {
	return errUnsupportedPlatform
}

func sendEgress(_ context.Context, _ string, _ netip.Addr, _ []byte, _ bool) error {
	return errUnsupportedPlatform
}

func observePackets(_ context.Context, _, _ string, _ uint16, _ []netip.Addr, _, _, _ string, _ time.Duration, _ io.Writer) error {
	return errUnsupportedPlatform
}

func readNFTStatus(_ context.Context, _, _ string, _ io.Writer) error {
	return errUnsupportedPlatform
}
