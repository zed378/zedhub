package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/obs/metrics"
)

type metricsServer interface {
	Run(context.Context) error
	Close() error
}

func defaultOpenMetrics(ctx context.Context, addr netip.AddrPort, r *metrics.Registry, refresh func()) (metricsServer, error) {
	return metrics.Listen(ctx, addr, r, refresh)
}

type certificateExpiry struct{ seconds atomic.Int64 }

func (e *certificateExpiry) store(cert tls.Certificate) {
	if len(cert.Certificate) == 0 {
		return
	}
	// ADR-221: the forwarder reparses DER rather than trusting a cached Leaf.
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		e.seconds.Store(leaf.NotAfter.Unix())
	}
}

func (e *certificateExpiry) get() time.Time { return time.Unix(e.seconds.Load(), 0) }
