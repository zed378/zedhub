package main

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/zed378/zedhub/internal/relay/certfile"
	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/relaytoken"
)

type relayServer interface {
	Run(context.Context) error
	Close() error
	OnStateUpdate()
	ReloadTLS(tls.Certificate) error
	Stats() forward.Stats
}

func listenCertReason(err error) string {
	switch reason := reloadReason(err); reason {
	case "unsupported", "custody", "cert", "key":
		return reason
	default:
		return "tls"
	}
}

func reloadReason(err error) string {
	switch {
	case errors.Is(err, certfile.ErrUnsupported):
		return "unsupported"
	case errors.Is(err, certfile.ErrInvalidCustody), errors.Is(err, certfile.ErrInvalidPath):
		return "custody"
	case errors.Is(err, certfile.ErrInvalidCert):
		return "cert"
	case errors.Is(err, certfile.ErrInvalidKey):
		return "key"
	case errors.Is(err, certfile.ErrReadFailed):
		return "read"
	case errors.Is(err, certfile.ErrInvalidPEM):
		return "pem"
	case errors.Is(err, certfile.ErrKeyMismatch):
		return "mismatch"
	default:
		return "failure"
	}
}

func (deps relayDeps) watchReload(ctx context.Context, cfg *config.RelayConfig, relay relayServer, events *stunserver.EventLogger, expiry *certificateExpiry) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-deps.reload:
			if !ok || ctx.Err() != nil {
				return
			}
			cert, err := deps.loadCert(cfg.TLSCertFile, cfg.TLSKeyFile)
			if err != nil {
				events.TLSReload(reloadReason(err), true)
			} else if err := relay.ReloadTLS(cert); err != nil {
				events.TLSReload("tls", true)
			} else {
				// ADR-221: failed reloads must keep the expiry of the certificate in use.
				expiry.store(cert)
				events.TLSReload("none", false)
			}
		}
	}
}

func watchFreshness(ctx context.Context, verifier *relaytoken.Verifier, events *stunserver.EventLogger) {
	// ADR-166: state can expire without another change in fetch outcome.
	ticks := time.NewTicker(time.Second)
	defer ticks.Stop()
	check := freshnessCheck(verifier, events)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks.C:
			check()
		}
	}
}

func freshnessCheck(verifier *relaytoken.Verifier, events *stunserver.EventLogger) func() {
	var seen, fresh bool
	return func() {
		next := verifier.StateFresh()
		if next == fresh {
			return
		}
		fresh = next
		if !seen {
			seen = true
			return
		}
		if fresh {
			events.RelayState("none", false)
		} else {
			events.RelayState("state_stale", true)
		}
	}
}
