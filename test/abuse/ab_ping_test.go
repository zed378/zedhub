//go:build linux

package abuse

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/ping"
	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/diag"
)

var _ lifecycle.Pinger = (*ping.Adapter)(nil)

type pingBoundaryAuthorization struct {
	scope context.Context
	calls atomic.Int32
	err   error
}

func (a *pingBoundaryAuthorization) ProbeContext(context.Context, netip.Addr) (context.Context, error) {
	a.calls.Add(1)
	return a.scope, a.err
}

type pingBoundaryStatus struct{}

func (pingBoundaryStatus) Status(context.Context) (lifecycle.Status, error) {
	return lifecycle.Status{State: "connected", GateOpen: true}, nil
}

type pingBoundaryPeers struct{}

func (pingBoundaryPeers) ResolvePeer(context.Context, string) (lifecycle.Peer, bool, error) {
	return lifecycle.Peer{
		NodeID: "node-b", Active: true,
		Addresses:     []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")},
		EchoAddresses: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")},
	}, true, nil
}

func TestAB21_PingSocketAdapterRejectsUnboundFallbackAndSecretErrors(t *testing.T) {
	requireRootLocalSocketTest(t)
	// AB-21: a missing managed device must fail at SO_BINDTODEVICE, before
	// any echo can use the host routing table. No network object is created.
	const missingInterface = "zhlab-u131none"
	if _, err := net.InterfaceByName(missingInterface); err == nil {
		t.Skip("test requires an absent zhlab-u131none interface")
	}
	for _, deny := range []bool{false, true} {
		for _, family := range []string{"--ipv4", "--ipv6"} {
			scope, cancel := context.WithTimeout(context.Background(), time.Minute)
			t.Cleanup(cancel)
			auth := &pingBoundaryAuthorization{scope: scope}
			if deny {
				auth.err = errors.New("SYNTHETIC_SECRET_PING_AUTHORIZATION")
			}
			adapter, err := ping.NewAdapter(context.Background(), func() string { return missingInterface }, auth)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := lifecycle.New(lifecycle.Dependencies{Status: pingBoundaryStatus{}, Peers: pingBoundaryPeers{}, Pinger: adapter})
			if err != nil {
				t.Fatal(err)
			}
			_, path, _ := startLocalSocketServer(t, localapi.Config{}, handler)
			var out, errout bytes.Buffer
			code := (cli.Runner{Stdout: &out, Stderr: &errout}).Run(context.Background(), []string{"ping", "node-b", "--socket", path, "--count", "1", "--probe-timeout", "100ms", family})
			if code == 0 || auth.calls.Load() != 1 {
				t.Fatalf("probe failed to reach the adapter or falsely succeeded: exit=%d calls=%d", code, auth.calls.Load())
			}
			if strings.Contains(out.String()+errout.String(), "SYNTHETIC_SECRET") || diag.ScanForSecretPatterns(context.Background(), &out) != nil || diag.ScanForSecretPatterns(context.Background(), &errout) != nil {
				t.Fatal("ping socket path disclosed a secret")
			}
		}
	}
}

func TestAB05_PingSocketAdapterRefusesExpiredGrant(t *testing.T) {
	requireRootLocalSocketTest(t)
	scope, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	auth := &pingBoundaryAuthorization{scope: scope}
	adapter, err := ping.NewAdapter(context.Background(), func() string { return "zhlab-u131none" }, auth)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := lifecycle.New(lifecycle.Dependencies{Status: pingBoundaryStatus{}, Peers: pingBoundaryPeers{}, Pinger: adapter})
	if err != nil {
		t.Fatal(err)
	}
	_, path, _ := startLocalSocketServer(t, localapi.Config{}, handler)
	var out, errout bytes.Buffer
	code := (cli.Runner{Stdout: &out, Stderr: &errout}).Run(context.Background(), []string{"ping", "node-b", "--socket", path, "--count", "1", "--probe-timeout", "100ms"})
	if code == 0 || auth.calls.Load() != 1 {
		t.Fatalf("expired grant not refused by adapter: exit=%d calls=%d", code, auth.calls.Load())
	}
}
