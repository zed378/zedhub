//go:build linux

package wgpacket_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/wg"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	childEnv = "ZEDHUB_WG_PACKET_CHILD"
	marker   = "7a686c61622d7061636b65742d74657374"
)

// ADR-094: UAPI sockets share the host filesystem across network namespaces;
// per-process names prevent synthetic endpoints colliding with one another.
var tunnel = fmt.Sprintf("zhlab-w%x", os.Getpid())

// TestAB03_AB10_WireGuardPackets covers P1-09/10 cryptokey routing with a
// receiving ADR-055 filter. A deliberately has no output filter: AB-03 must
// reach WireGuard rather than pass because the sender rejected its own attack.
func TestAB03_AB10_WireGuardPackets(t *testing.T) {
	if os.Getenv("ZEDHUB_TEST_WG_PACKETS") != "1" {
		t.Skip("set ZEDHUB_TEST_WG_PACKETS=1 for root-only namespace tests")
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit packet tests require root")
	}
	if ns := os.Getenv(childEnv); ns != "" {
		identity(t, ns)
		if os.Getenv("ZEDHUB_WG_ROLE") == "receiver" {
			receiver(t)
		} else {
			sender(t)
		}
		return
	}
	for _, name := range []string{"ip", "nft", "ping"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatal(err)
		}
	}
	for _, backend := range []wg.Backend{wg.BackendUserspace, wg.BackendKernel} {
		t.Run(backend.String(), func(t *testing.T) {
			a := fmt.Sprintf("zhlab-wgp-%d-%d-a", os.Getpid(), backend)
			b := fmt.Sprintf("zhlab-wgp-%d-%d-b", os.Getpid(), backend)
			for _, ns := range []string{a, b} {
				run(t, "ip", "netns", "add", ns)
				t.Cleanup(func() { run(t, "ip", "netns", "del", ns) })
			}
			// P1-10 shared-host constraint: both links are born in A, never root.
			nsrun(t, a, "ip", "link", "add", "zhlab-a", "type", "veth", "peer", "name", "zhlab-b")
			nsrun(t, a, "ip", "link", "set", "zhlab-b", "netns", b)
			for i, ns := range []string{a, b} {
				dev := []string{"zhlab-a", "zhlab-b"}[i]
				nsrun(t, ns, "ip", "link", "set", "lo", "up")
				nsrun(t, ns, "ip", "addr", "add", fmt.Sprintf("192.0.2.%d/24", i+1), "dev", dev)
				nsrun(t, ns, "ip", "link", "set", dev, "up")
			}
			if backend == wg.BackendKernel {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, "ip", "netns", "exec", a,
					"ip", "link", "add", "zhlab-probe", "type", "wireguard").CombinedOutput()
				if err != nil {
					if bytes.Contains(out, []byte("Operation not supported")) || bytes.Contains(out, []byte("Unknown device type")) {
						t.Skip("kernel WireGuard unavailable")
					}
					t.Fatalf("kernel availability probe: %v: %s", err, out)
				}
				nsrun(t, a, "ip", "link", "del", "zhlab-probe")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
			defer cancel()
			cmd := child(t, ctx, a, "sender", backend)
			cmd.Env = append(cmd.Env, "ZEDHUB_WG_PEER_NS="+b)
			out, err := cmd.CombinedOutput()
			t.Logf("%s packet child:\n%s", backend, out)
			if err != nil {
				t.Fatalf("packet child: %v", err)
			}
		})
	}
}

func identity(t *testing.T, ns string) {
	t.Helper()
	if !strings.HasPrefix(ns, "zhlab-") || strings.ContainsAny(ns, "/\n\x00") {
		t.Fatal("refusing unowned namespace")
	}
	if strings.TrimSpace(string(run(t, "ip", "netns", "identify"))) != ns {
		t.Fatal("refusing network operation outside expected namespace")
	}
}

func run(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- P1-10 synthetic test arguments; mutations are namespace-scoped.
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", name, err, out)
	}
	return out
}

func nsrun(t *testing.T, ns string, args ...string) []byte {
	t.Helper()
	if !strings.HasPrefix(ns, "zhlab-") {
		t.Fatal("refusing unowned namespace")
	}
	return run(t, "ip", append([]string{"netns", "exec", ns}, args...)...)
}

func child(t *testing.T, ctx context.Context, ns, role string, backend wg.Backend) *exec.Cmd {
	t.Helper()
	if !strings.HasPrefix(ns, "zhlab-") {
		t.Fatal("refusing unowned namespace")
	}
	exe, err := os.Executable()
	check(t, err)
	// #nosec G204 -- P1-10 re-exec only this binary in an owned namespace.
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns, exe,
		"-test.run=^TestAB03_AB10_WireGuardPackets$", "-test.timeout=65s")
	cmd.Env = append(os.Environ(), childEnv+"="+ns, "ZEDHUB_WG_ROLE="+role,
		"ZEDHUB_WG_BACKEND="+strconv.Itoa(int(backend)))
	return cmd
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func localKey(t *testing.T) (wg.PrivateKey, [32]byte) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	check(t, err)
	pub := [32]byte(key.PublicKey())
	priv, err := wg.NewPrivateKey([32]byte(key))
	clear(key[:])
	check(t, err)
	return priv, pub
}

func backend(t *testing.T) wg.Backend {
	t.Helper()
	n, err := strconv.Atoi(os.Getenv("ZEDHUB_WG_BACKEND"))
	check(t, err)
	if n != int(wg.BackendUserspace) && n != int(wg.BackendKernel) {
		t.Fatal("invalid backend")
	}
	return wg.Backend(n)
}

func prefixes(node int) []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("100.64.0.%d/32", node)),
		netip.MustParsePrefix(fmt.Sprintf("fd00:db8::%d/128", node))}
}

func device(t *testing.T, ctx context.Context, impl wg.Backend) *wg.Manager {
	t.Helper()
	m, err := wg.NewManager(wg.ManagerConfig{InterfaceName: tunnel, Backend: impl, ListenPort: 51820})
	check(t, err)
	t.Cleanup(func() { check(t, m.Close()) })
	check(t, m.EnsureDevice(ctx, false))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		check(t, m.Teardown(cleanup))
	})
	return m
}

func spec(priv wg.PrivateKey, pub, peer [32]byte, self int) wg.DeviceSpec {
	other := 3 - self
	ep := netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:51820", other))
	return wg.DeviceSpec{PrivateKey: priv, PublicKey: pub, ListenPort: 51820, MTU: wg.TunnelMTU,
		SelfAddresses: prefixes(self), Peers: []admission.WireGuardPeer{{NodeID: "synthetic-peer",
			PublicKey: peer, AllowedIPs: prefixes(other), Endpoint: &ep}}}
}

type observation struct {
	Public                       [32]byte
	UDP, Transport, Inner, Leaks int
}

func receiver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	priv, pub := localKey(t)
	var peer [32]byte
	raw, err := hex.DecodeString(os.Getenv("ZEDHUB_WG_PEER_PUBLIC"))
	check(t, err)
	if len(raw) != len(peer) {
		t.Fatal("invalid public key width")
	}
	copy(peer[:], raw)
	m, err := filter.NewManager(filter.Config{TableName: "zhlab-wgp-filter", InterfaceName: tunnel})
	check(t, err)
	check(t, m.EnsureClosedTable(ctx, false))
	self, remote := prefixes(2), prefixes(1)
	p := admission.FilterPolicy{Self4: []netip.Addr{self[0].Addr()}, Self6: []netip.Addr{self[1].Addr()},
		Peer4: []netip.Addr{remote[0].Addr()}, Peer6: []netip.Addr{remote[1].Addr()},
		GrantIn4: []admission.AddressPair4{{Src: remote[0].Addr(), Dst: self[0].Addr()}},
		GrantIn6: []admission.AddressPair6{{Src: remote[1].Addr(), Dst: self[1].Addr()}}}
	check(t, m.ReplaceSets(ctx, p))
	d := device(t, ctx, backend(t))
	s := spec(priv, pub, peer, 2)
	check(t, d.Apply(ctx, s))
	check(t, d.Verify(ctx, s)) // ADR-094: exact AllowedIPs, routes and addresses.
	_, err = m.VerifyStaticSets(ctx, p, "")
	check(t, err)
	check(t, m.OpenGate(ctx, 55*time.Second))
	outer, inner := capture(t, "zhlab-b", unix.ETH_P_IP), capture(t, tunnel, unix.ETH_P_ALL)
	obs := observation{Public: pub}
	enc := json.NewEncoder(os.Stdout)
	check(t, enc.Encode(obs))
	// P1-10 bounded local test control, no private key crosses the pipe.
	scanner := bufio.NewScanner(io.LimitReader(os.Stdin, 1024))
	scanner.Buffer(make([]byte, 32), 32)
	for scanner.Scan() {
		if scanner.Text() == "stop" {
			check(t, m.CloseGate(ctx))
			return
		}
		switch scanner.Text() {
		case "stats":
		case "close":
			check(t, m.CloseGate(ctx))
		case "open":
			check(t, m.OpenGate(ctx, 45*time.Second))
		default:
			t.Fatal("invalid test command")
		}
		drain(t, outer, false, &obs)
		drain(t, inner, true, &obs)
		check(t, enc.Encode(obs))
	}
	check(t, scanner.Err())
}

func capture(t *testing.T, name string, protocol int) int {
	t.Helper()
	iface, err := net.InterfaceByName(name)
	check(t, err)
	// #nosec G115 -- callers supply only ETH_P_IP or ETH_P_ALL.
	p := int((uint16(protocol)<<8)&0xff00 | uint16(protocol)>>8)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, p)
	check(t, err)
	t.Cleanup(func() { check(t, unix.Close(fd)) })
	// #nosec G115 -- p is a byte-swapped 16-bit Ethernet protocol.
	check(t, unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(p), Ifindex: iface.Index}))
	return fd
}

func drain(t *testing.T, fd int, overlay bool, obs *observation) {
	t.Helper()
	buf := make([]byte, 2048)
	canary, err := hex.DecodeString(marker)
	check(t, err)
	for range 1024 {
		n, from, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) {
			return
		}
		check(t, err)
		addr, ok := from.(*unix.SockaddrLinklayer)
		if !ok || addr.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if overlay {
			// Only received echo requests count; no IPv6 background probes.
			if n >= 28 && buf[0]>>4 == 4 && buf[9] == 1 && buf[20] == 8 ||
				n >= 48 && buf[0]>>4 == 6 && buf[6] == 58 && buf[40] == 128 {
				obs.Inner++
			}
			continue
		}
		if bytes.Contains(buf[:n], canary) {
			obs.Leaks++
		}
		if n < 28 || buf[0]>>4 != 4 || buf[9] != 17 {
			continue
		}
		h := int(buf[0]&15) * 4
		if h < 20 || n < h+12 || binary.BigEndian.Uint16(buf[h+2:h+4]) != 51820 {
			continue
		}
		obs.UDP++
		if binary.LittleEndian.Uint32(buf[h+8:h+12]) == 4 {
			obs.Transport++
		}
	}
	t.Fatal("packet capture exceeded test bound")
}

func sender(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	priv, pub := localKey(t)
	cmd := child(t, ctx, os.Getenv("ZEDHUB_WG_PEER_NS"), "receiver", backend(t))
	cmd.Env = append(cmd.Env, "ZEDHUB_WG_PEER_PUBLIC="+hex.EncodeToString(pub[:]))
	in, err := cmd.StdinPipe()
	check(t, err)
	out, err := cmd.StdoutPipe()
	check(t, err)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	check(t, cmd.Start())
	waited := false
	t.Cleanup(func() {
		_ = in.Close()
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	dec := json.NewDecoder(io.LimitReader(out, 16<<10))
	var initial observation
	if err := dec.Decode(&initial); err != nil {
		rest, _ := io.ReadAll(io.MultiReader(dec.Buffered(), io.LimitReader(out, 8<<10)))
		t.Fatalf("receiver child did not report: %v: %q %q", err, rest, stderr.String())
	}
	exchange := func(command string) observation {
		t.Helper()
		_, e := io.WriteString(in, command+"\n")
		check(t, e)
		var o observation
		check(t, dec.Decode(&o))
		if o.Leaks != 0 {
			t.Fatal("AB-10: plaintext canary on underlay")
		}
		return o
	}
	stats := func() observation { return exchange("stats") }
	m := device(t, ctx, backend(t))
	s := spec(priv, pub, initial.Public, 1)
	check(t, m.Apply(ctx, s))
	check(t, m.Verify(ctx, s))
	t.Run("AB03_RejectWideAllowedIPs", func(t *testing.T) {
		for _, prefix := range []string{"100.64.0.0/24", "0.0.0.0/0", "fd00:db8::/64", "::/0"} {
			wide := spec(priv, pub, initial.Public, 1)
			wide.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix(prefix)}
			if err := m.Apply(ctx, wide); err == nil {
				t.Fatal("AB-03: broad AllowedIPs accepted")
			}
			check(t, m.Verify(ctx, s))
		}
	})
	for family, args := range [][]string{{"-4", "100.64.0.1", "100.64.0.2", "100.64.0.3/32"},
		{"-6", "fd00:db8::1", "fd00:db8::2", "fd00:db8::3/128"}} {
		t.Run(fmt.Sprintf("IPv%d", 4+family*2), func(t *testing.T) {
			before := stats()
			ping(t, args[0], args[1], args[2], true)
			after := stats()
			if after.Inner <= before.Inner || after.Transport <= before.Transport {
				t.Fatal("positive control requires decrypted echo and encrypted transport")
			}
			exchange("close")
			ping(t, args[0], args[1], args[2], false)
			closed := stats()
			if closed.Inner <= after.Inner || closed.Transport <= after.Transport {
				t.Fatal("AB-10: closed-filter probe must reach decrypted ingress")
			}
			exchange("open")
			ping(t, args[0], args[1], args[2], true)
			after = stats()
			// AB-03: a local attacker may choose any inner source. Receiver
			// cryptokey routing, not its output filter, must reject this one.
			run(t, "ip", "addr", "add", args[3], "dev", "lo")
			spoof := strings.Split(args[3], "/")[0]
			ping(t, args[0], spoof, args[2], false)
			rejected := stats()
			if rejected.Transport <= after.Transport || rejected.Inner != after.Inner {
				t.Fatal("AB-03: require ciphertext arrival with no decrypted spoof")
			}
			run(t, "ip", "addr", "del", args[3], "dev", "lo")
			// AB-10: rotate sender identity only; B still trusts the original.
			unknownPriv, unknownPub := localKey(t)
			unknown := spec(unknownPriv, unknownPub, initial.Public, 1)
			check(t, m.Apply(ctx, unknown))
			ping(t, args[0], args[1], args[2], false)
			denied := stats()
			if denied.UDP <= rejected.UDP || denied.Inner != rejected.Inner {
				t.Fatal("AB-10: require unknown-key attempt without plaintext delivery")
			}
			check(t, m.Apply(ctx, s))
			check(t, m.Verify(ctx, s))
			ping(t, args[0], args[1], args[2], true)
		})
		if t.Failed() {
			break
		}
	}
	_, err = io.WriteString(in, "stop\n")
	check(t, err)
	check(t, in.Close())
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatalf("receiver: %v: %s", err, stderr.String())
	}
}

func ping(t *testing.T, family, source, dest string, allowed bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	count := "1"
	if allowed {
		// P1-10: allow handshake recovery after the deliberate unknown-key
		// attempt while retaining a bounded positive-control deadline.
		count = "3"
	}
	// #nosec G204 -- P1-09 fixed synthetic ICMP addresses, never secret input.
	out, err := exec.CommandContext(ctx, "ping", family, "-n", "-c", count, "-W", "3",
		"-p", marker, "-I", source, dest).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("ping command deadline exceeded")
	}
	if allowed {
		if err != nil {
			t.Fatalf("authorized echo failed: %v: %s", err, out)
		}
		return
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("expected transmitted echo timeout (exit 1): %v: %s", err, out)
	}
}
