package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func freePort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

func TestDiscoprobe_ConfirmsThroughAnAttack(t *testing.T) {
	dir := t.TempDir()
	responderKey, proberKey := filepath.Join(dir, "responder"), filepath.Join(dir, "prober")
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), freePort(t))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	respondCtx, stopResponder := context.WithCancel(ctx)

	type answer struct {
		res result
		err error
	}
	responder, attacker := make(chan answer, 1), make(chan answer, 1)
	go func() {
		r, err := serve(respondCtx, config{mode: "respond", keyOut: responderKey, peerKey: proberKey, localPort: target.Port()})
		responder <- answer{r, err}
	}()
	go func() {
		r, err := attack(ctx, config{mode: "attack", peerKey: proberKey, target: target})
		attacker <- answer{r, err}
	}()
	got, err := serve(ctx, config{mode: "probe", keyOut: proberKey, peerKey: responderKey, target: target})
	if err != nil || got.Confirmed != 1 || got.Remote != target.String() {
		t.Fatalf("err = %v, confirmed = %d", err, got.Confirmed)
	}
	if want := netip.AddrPortFrom(target.Addr(), got.LocalPort).String(); got.ObservedSelf != want {
		t.Fatal("the responder observed another address")
	}
	a := <-attacker
	stopResponder()
	r := <-responder
	if a.err != nil || a.res.Sent == 0 || a.res.ReplyBytes != 0 {
		t.Fatalf("attack: err = %v, sent = %d, reply bytes = %d", a.err, a.res.Sent, a.res.ReplyBytes)
	}
	if r.err != nil || r.res.Stats.Confirmed != 0 || r.res.Stats.DroppedUnknown == 0 {
		t.Fatalf("responder: err = %v, confirmed = %d, unknown = %d", r.err, r.res.Stats.Confirmed, r.res.Stats.DroppedUnknown)
	}
}

func TestDiscoprobe_Arguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"-mode=probe", "-peer-key=a", "-key-out=b"},
		{"-mode=respond", "-peer-key=a", "-key-out=b", "-target=127.0.0.1:1"},
		{"-mode=attack", "-target=host.example:1", "-peer-key=a"},
		{"-mode=other", "-target=127.0.0.1:1", "-peer-key=a"},
		{"-mode=attack", "-target=127.0.0.1:1", "-peer-key=a", "-duration=2m"},
	} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out); err != errInvalidArgs || out.Len() != 0 {
			t.Fatalf("args %q: err = %v, output = %d bytes", args, err, out.Len())
		}
	}
	if _, err := json.Marshal(result{}); err != nil {
		t.Fatal(err)
	}
}
