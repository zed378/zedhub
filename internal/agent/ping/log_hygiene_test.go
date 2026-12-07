package ping

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// AB-21: socket failures expose categories, never raw OS diagnostics.
func TestAB21_ProbeReceiveAndDeadlineErrorsStayPrivate(t *testing.T) {
	for _, stage := range []string{"deadline", "read"} {
		t.Run(stage, func(t *testing.T) {
			conn := &hygieneConn{stage: stage}
			results, err := probeWithConn(context.Background(), netip.MustParseAddr("100.64.0.2"), 1, time.Second, conn)
			if !errors.Is(err, ErrProbeFailed) {
				t.Fatal("socket failure lost its category")
			}
			if strings.Contains(fmt.Sprintf("%+v %+v", results, err), "SYNTHETIC_U324") {
				t.Fatal("socket failure disclosed raw diagnostics")
			}
		})
	}
}

type hygieneConn struct{ stage string }

func (c *hygieneConn) SetDeadline(time.Time) error {
	if c.stage == "deadline" {
		return errors.New("SYNTHETIC_U324_PRIVATE_KEY")
	}
	return nil
}
func (*hygieneConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (*hygieneConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, errors.New("SYNTHETIC_U324_COOKIE_TOKEN")
}
func (*hygieneConn) Close() error { return nil }

// AB-21: the diagnostic summary cannot serialize peer status strings or zones.
func TestAB21_SummaryExcludesRawPeerFields(t *testing.T) {
	const canary = "SYNTHETIC_U324_PEER_INPUT"
	results := []Result{{PeerIP: netip.MustParseAddr("fd00::2%" + canary), Status: Status(canary)}}
	raw, err := json.Marshal(Summarize(results))
	if err != nil {
		t.Fatal("summary encoding failed")
	}
	if strings.Contains(string(raw), canary) {
		t.Fatal("summary disclosed raw peer fields")
	}
}
