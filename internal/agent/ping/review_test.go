package ping

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAB05_PingCancellationDuringReplyFlood(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &reviewConn{cancel: cancel}
	_, err := probeWithConn(ctx, netip.MustParseAddr("100.64.0.2"), 1, time.Second, c)
	if !errors.Is(err, context.Canceled) || c.reads != 1 {
		t.Fatalf("cancellation not honored during readable flood: reads=%d", c.reads)
	}
}

func TestAB21_PingShortWriteAndSafeErrors(t *testing.T) {
	for _, c := range []*reviewConn{{short: true}, {writeErr: errors.New("SYNTHETIC_SECRET_PING")}} {
		_, err := probeWithConn(context.Background(), netip.MustParseAddr("100.64.0.2"), 1, time.Second, c)
		if !errors.Is(err, ErrProbeFailed) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || c.reads != 0 {
			t.Fatal("failed send was not safely rejected before receiving")
		}
	}
}

func TestAB21_PingUnboundProbeFailsClosed(t *testing.T) {
	_, err := Probe(context.Background(), netip.MustParseAddr("100.64.0.2"), 1, time.Second)
	if err == nil || err == ErrProbeFailed {
		t.Fatal("probe without managed interface must fail before socket creation")
	}
}

func TestAB21_PingInterfaceValidationBeforeSocket(t *testing.T) {
	for _, name := range []string{"", "../eth0", "bad\x00name", "0123456789012345"} {
		_, err := ProbeOnInterface(context.Background(), name, netip.MustParseAddr("100.64.0.2"), 1, time.Second)
		if !errors.Is(err, ErrInterfaceRequired) {
			t.Fatal("unsafe interface accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ProbeOnInterface(ctx, "zhlab-wg", netip.MustParseAddr("100.64.0.2"), 1, time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("canceled probe attempted socket creation")
	}
}

type reviewConn struct {
	cancel   context.CancelFunc
	reads    int
	short    bool
	writeErr error
}

func (*reviewConn) SetDeadline(time.Time) error { return nil }
func (c *reviewConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if c.short {
		return len(b) - 1, nil
	}
	return len(b), c.writeErr
}
func (c *reviewConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.reads++
	if c.cancel != nil && c.reads == 1 {
		c.cancel()
		return 0, nil, nil
	}
	return 0, nil, errors.New("SYNTHETIC_SECRET_READ")
}
func (*reviewConn) Close() error { return nil }
