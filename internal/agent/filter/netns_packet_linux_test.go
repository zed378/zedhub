//go:build linux

package filter

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const packetChildEnv = "ZEDHUB_NFT_PACKET_CHILD"

// TestAB03_AB10_AB11_AB12_NFTPackets exercises the ADR-055/056 filter on a
// veth, not WireGuard: backend encryption/AllowedIPs still need separate tests.
// Removing a gate, grant, fragment rule or live-state flush must fail a case.
func TestAB03_AB10_AB11_AB12_NFTPackets(t *testing.T) {
	if os.Getenv("ZEDHUB_TEST_NFT_PACKETS") != "1" {
		t.Skip("set ZEDHUB_TEST_NFT_PACKETS=1 for root-only packet tests")
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit packet test requires root")
	}
	if ns := os.Getenv(packetChildEnv); ns != "" {
		packetIdentity(t, ns)
		if frame := os.Getenv("ZEDHUB_NFT_PACKET_FRAME"); frame != "" {
			packetInject(t, frame)
			return
		}
		packetCases(t, ns, os.Getenv("ZEDHUB_NFT_PACKET_PEER"))
		return
	}
	for _, tool := range []string{"ip", "nft", "ping", "sysctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}
	agent := fmt.Sprintf("zhlab-pkt-%d-a", os.Getpid())
	peer := fmt.Sprintf("zhlab-pkt-%d-b", os.Getpid())
	for _, ns := range []string{agent, peer} {
		packetCommand(t, "ip", "netns", "add", ns)
		// P1-09: register after each successful creation, so partial setup cleans up.
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if out, err := exec.CommandContext(ctx, "ip", "netns", "del", ns).CombinedOutput(); err != nil {
				t.Errorf("delete owned namespace %s: %v: %s", ns, err, out)
			}
		})
	}
	// P1-09 shared-host isolation: BOTH ends are born inside the owned namespace.
	packetNS(t, agent, "ip", "link", "add", "zhlab-a", "type", "veth", "peer", "name", "zhlab-b")
	packetNS(t, agent, "ip", "link", "set", "zhlab-b", "netns", peer)
	for i, ns := range []string{agent, peer} {
		ifname := []string{"zhlab-a", "zhlab-b"}[i]
		mac := []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}[i]
		// P1-09: suppress background IPv6 probes, otherwise their drop counters
		// could falsely satisfy a negative test for a different packet.
		packetNS(t, ns, "sysctl", "-qw", "net.ipv6.conf."+ifname+".router_solicitations=0",
			"net.ipv6.conf."+ifname+".accept_dad=0", "net.ipv6.conf."+ifname+".autoconf=0")
		packetNS(t, ns, "ip", "link", "set", ifname, "addrgenmode", "none")
		packetNS(t, ns, "ip", "link", "set", ifname, "address", mac)
		packetNS(t, ns, "ip", "link", "set", "lo", "up")
		packetNS(t, ns, "ip", "link", "set", ifname, "up")
		addresses := []string{"100.64.0.1/24", "100.64.0.4/24", "fd00:db8::1/64", "fd00:db8::4/64"}
		if i == 1 {
			addresses = []string{"100.64.0.2/24", "100.64.0.3/24", "fd00:db8::2/64", "fd00:db8::3/64"}
		}
		for _, addr := range addresses {
			args := []string{"ip", "addr", "add", addr, "dev", ifname}
			if strings.Contains(addr, ":") {
				args = append(args, "nodad")
			}
			packetNS(t, ns, args...)
		}
		remote := []string{"100.64.0.2", "100.64.0.3", "fd00:db8::2", "fd00:db8::3"}
		remoteMAC := "02:00:00:00:00:02"
		if i == 1 {
			remote = []string{"100.64.0.1", "100.64.0.4", "fd00:db8::1", "fd00:db8::4"}
			remoteMAC = "02:00:00:00:00:01"
		}
		// ADR-055 rejects IPv6 NS/NA on the overlay; permanent neighbors avoid
		// making successful pings depend on an exception to that contract.
		for _, addr := range remote {
			packetNS(t, ns, "ip", "neigh", "replace", addr, "lladdr", remoteMAC, "nud", "permanent", "dev", ifname)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", agent, executable,
		"-test.run=^TestAB03_AB10_AB11_AB12_NFTPackets$", "-test.v", "-test.timeout=40s")
	cmd.Env = append(os.Environ(), packetChildEnv+"="+agent, "ZEDHUB_NFT_PACKET_PEER="+peer)
	out, err := cmd.CombinedOutput()
	t.Logf("namespace packet tests:\n%s", out)
	if err != nil {
		t.Fatalf("packet child: %v", err)
	}
}

func packetIdentity(t *testing.T, ns string) {
	t.Helper()
	if !strings.HasPrefix(ns, "zhlab-") || strings.ContainsAny(ns, "/\n\x00") {
		t.Fatal("refusing namespace outside zhlab- ownership")
	}
	if out := packetCommand(t, "ip", "netns", "identify"); strings.TrimSpace(string(out)) != ns {
		t.Fatal("refusing nft/socket operation outside expected namespace")
	}
}

func packetCommand(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// #nosec G204 -- P1-09 test-only commands and synthetic namespace arguments.
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return out
}

func packetNS(t *testing.T, ns string, args ...string) []byte {
	t.Helper()
	if !strings.HasPrefix(ns, "zhlab-") {
		t.Fatal("refusing unowned namespace")
	}
	return packetCommand(t, "ip", append([]string{"netns", "exec", ns}, args...)...)
}

func packetCases(t *testing.T, ns, peer string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	m, err := NewManager(Config{TableName: "zhlab-packets", InterfaceName: "zhlab-a"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(m.EnsureClosedTable(ctx, false))
	check(m.ReplaceSets(ctx, fixturePolicy()))
	open := func(ttl time.Duration) {
		packetIdentity(t, ns)
		check(m.OpenGate(ctx, ttl))
	}
	closeGate := func() {
		packetIdentity(t, ns)
		check(m.CloseGate(ctx))
	}
	for _, ipv6 := range []bool{false, true} {
		family := "IPv4"
		self, inPeer, outPeer := "100.64.0.1", "100.64.0.2", "100.64.0.3"
		if ipv6 {
			family = "IPv6"
			self, inPeer, outPeer = "fd00:db8::1", "fd00:db8::2", "fd00:db8::3"
		}
		t.Run(family, func(t *testing.T) {
			closeGate()
			t.Run("AB10_ClosedGate", func(t *testing.T) {
				packetDrop(t, ns, peer, packetFrame(ipv6, 2, 1, "echo"))
				packetPingDenied(t, ns, self, outPeer)
			})
			open(20 * time.Second)
			t.Run("AB11_GrantedRequestAndMatchedReply", func(t *testing.T) {
				packetPing(t, ns, self, outPeer)
				packetPing(t, peer, inPeer, self)
				// P1-09: prove the raw injector reaches an accept verdict too;
				// broken frame construction must not masquerade as deny evidence.
				before := packetVerdicts(t, ns, "accept")
				packetTransmit(t, peer, packetFrame(ipv6, 2, 1, "echo"))
				if packetVerdicts(t, ns, "accept") <= before {
					t.Fatal("valid injected echo did not reach an accept verdict")
				}
			})
			for _, tc := range []struct {
				name     string
				src, dst byte
				kind     string
			}{
				{"AB11_UnsolicitedReply", 3, 1, "reply"},
				{"AB03_UnassignedSource", 9, 1, "echo"},
				{"AB03_UnassignedDestination", 2, 4, "echo"},
				{"AB11_ReverseInitiationAfterReply", 3, 1, "echo"},
				{"AB11_TCP", 2, 1, "tcp"},
				{"AB11_UDP", 2, 1, "udp"},
				{"AB11_FirstFragment", 2, 1, "first-fragment"},
				{"AB11_TrailingFragment", 2, 1, "last-fragment"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					packetDrop(t, ns, peer, packetFrame(ipv6, tc.src, tc.dst, tc.kind))
				})
			}
			if ipv6 {
				t.Run("AB11_AtomicFragment", func(t *testing.T) {
					packetDrop(t, ns, peer, packetFrame(true, 2, 1, "atomic-fragment"))
				})
			}
			t.Run("AB12_RevokedGrant", func(t *testing.T) {
				packetPing(t, ns, self, outPeer)
				closeGate()
				policy := fixturePolicy()
				policy.GrantIn4, policy.GrantIn6 = nil, nil
				policy.GrantOut4, policy.GrantOut6 = nil, nil
				check(m.ReplaceSets(ctx, policy))
				open(20 * time.Second)
				packetDrop(t, ns, peer, packetFrame(ipv6, 2, 1, "echo"))
				packetDrop(t, ns, peer, packetFrame(ipv6, 3, 1, "late-reply"))
				packetPingDenied(t, ns, self, outPeer)
				closeGate()
				check(m.ReplaceSets(ctx, fixturePolicy()))
			})
			t.Run("AB10_CloseGate", func(t *testing.T) {
				open(20 * time.Second)
				packetPing(t, peer, inPeer, self)
				closeGate()
				packetDrop(t, ns, peer, packetFrame(ipv6, 2, 1, "echo"))
			})
			t.Run("AB10_GateExpiry", func(t *testing.T) {
				open(1500 * time.Millisecond)
				packetPing(t, peer, inPeer, self)
				timer := time.NewTimer(1700 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				packetDrop(t, ns, peer, packetFrame(ipv6, 2, 1, "echo"))
			})
		})
	}
}

func packetPing(t *testing.T, ns, src, dst string) {
	t.Helper()
	packetNS(t, ns, "ping", "-n", "-c", "1", "-W", "1", "-e", "48879", "-I", src, dst)
}

func packetPingDenied(t *testing.T, ns, src, dst string) {
	t.Helper()
	before := packetDrops(t, ns)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ping", "-n", "-c", "1", "-W", "1", "-I", src, dst)
	if out, err := cmd.CombinedOutput(); err == nil || ctx.Err() != nil {
		t.Fatalf("expected filtered ping, not success or command timeout: %v: %s", err, out)
	}
	if packetDrops(t, ns) <= before {
		t.Fatal("denied outbound ping did not reach a filter drop verdict")
	}
}

// packetDrop observes actual terminal drop verdicts, rather than treating a
// failed ping or malformed packet rejected by the IP stack as AB-11 evidence.
func packetDrop(t *testing.T, ns, peer string, frame []byte) {
	t.Helper()
	before := packetDrops(t, ns)
	packetTransmit(t, peer, frame)
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if packetDrops(t, ns) > before {
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("injected packet did not increment a filter drop verdict counter")
		case <-tick.C:
		}
	}
}

func packetTransmit(t *testing.T, peer string, frame []byte) {
	t.Helper()
	if !strings.HasPrefix(peer, "zhlab-") {
		t.Fatal("refusing injector outside owned namespace")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", peer, executable,
		"-test.run=^TestAB03_AB10_AB11_AB12_NFTPackets$", "-test.timeout=2s")
	cmd.Env = append(os.Environ(), packetChildEnv+"="+peer, "ZEDHUB_NFT_PACKET_FRAME="+hex.EncodeToString(frame))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("inject: %v: %s", err, out)
	}
}

func packetDrops(t *testing.T, ns string) uint64 {
	t.Helper()
	return packetVerdicts(t, ns, "drop")
}

func packetVerdicts(t *testing.T, ns, verdict string) uint64 {
	t.Helper()
	packetIdentity(t, ns)
	raw := packetCommand(t, "nft", "-j", "list", "table", "inet", "zhlab-packets")
	var listing struct {
		NFTables []struct {
			Rule *struct {
				Expr []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &listing); err != nil {
		t.Fatal(err)
	}
	var total uint64
	for _, object := range listing.NFTables {
		if object.Rule == nil {
			continue
		}
		var packets uint64
		var matched bool
		for _, expr := range object.Rule.Expr {
			if _, ok := expr[verdict]; ok {
				matched = true
			}
			if counter, ok := expr["counter"]; ok {
				var c struct {
					Packets uint64 `json:"packets"`
				}
				if err := json.Unmarshal(counter, &c); err != nil {
					t.Fatal(err)
				}
				packets += c.Packets
			}
		}
		if matched {
			total += packets
		}
	}
	return total
}

func packetInject(t *testing.T, encoded string) {
	t.Helper()
	frame, err := hex.DecodeString(encoded)
	if err != nil || len(frame) < 14 || len(frame) > 1500 {
		t.Fatal("invalid synthetic frame")
	}
	iface, err := net.InterfaceByName("zhlab-b")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
	}()
	if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: iface.Index, Halen: 6}); err != nil {
		t.Fatal(err)
	}
}

func packetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) // #nosec G115 -- folded to 16 bits above.
}

func packetFrame(ipv6 bool, source, destination byte, kind string) []byte {
	proto := byte(1)
	payload := make([]byte, 16)
	payload[0] = 8
	// AB-11: deterministic id/seq never match the preceding ping process.
	binary.BigEndian.PutUint16(payload[4:6], 0xbeef)
	binary.BigEndian.PutUint16(payload[6:8], 0x7231)
	copy(payload[8:], "zhlabpkt")
	if kind == "reply" || kind == "late-reply" {
		payload[0] = 0
	}
	if kind == "late-reply" {
		binary.BigEndian.PutUint16(payload[6:8], 1)
	}
	if kind == "tcp" {
		proto, payload = 6, make([]byte, 24)
		payload[12], payload[13] = 0x50, 0x02
	}
	if kind == "udp" {
		proto = 17
		binary.BigEndian.PutUint16(payload[4:6], uint16(len(payload)))
		payload[6], payload[7] = 0, 0
	}
	if proto != 1 {
		binary.BigEndian.PutUint16(payload[0:2], 23456)
		binary.BigEndian.PutUint16(payload[2:4], 23457)
	}
	var header []byte
	ether := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}
	if ipv6 {
		ether[12], ether[13] = 0x86, 0xdd
		header = make([]byte, 40)
		header[0], header[7] = 0x60, 64
		src, dst := netip.MustParseAddr("fd00:db8::").As16(), netip.MustParseAddr("fd00:db8::").As16()
		src[15], dst[15] = source, destination
		copy(header[8:24], src[:])
		copy(header[24:40], dst[:])
		if proto == 1 {
			proto = 58
			payload[0] = 128
			if kind == "reply" || kind == "late-reply" {
				payload[0] = 129
			}
		}
	} else {
		header = make([]byte, 20)
		header[0], header[8] = 0x45, 64
		copy(header[12:16], []byte{100, 64, 0, source})
		copy(header[16:20], []byte{100, 64, 0, destination})
	}
	checksumData := append([]byte(nil), payload...)
	if ipv6 || proto != 1 {
		var pseudo []byte
		if ipv6 {
			pseudo = append(pseudo, header[8:40]...)
			pseudo = append(pseudo, 0, 0, 0, byte(len(payload)), 0, 0, 0, proto)
		} else {
			pseudo = append(pseudo, header[12:20]...)
			pseudo = append(pseudo, 0, proto, 0, byte(len(payload)))
		}
		checksumData = append(pseudo, payload...)
	}
	checksumOffset := 2
	if proto == 6 {
		checksumOffset = 16
	}
	if proto == 17 {
		checksumOffset = 6
	}
	binary.BigEndian.PutUint16(payload[checksumOffset:], packetChecksum(checksumData))
	if strings.Contains(kind, "fragment") {
		if ipv6 {
			fragment := []byte{proto, 0, 0, 0, 0x12, 0x34, 0x56, 0x78}
			if kind == "first-fragment" {
				fragment[3] = 1
			}
			if kind == "last-fragment" {
				fragment[3] = 16
			}
			payload = append(fragment, payload...)
			proto = 44
		} else {
			header[4], header[5] = 0x12, 0x34
			if kind == "first-fragment" {
				header[6] = 0x20
			} else {
				header[7] = 2
			}
		}
	}
	if ipv6 {
		header[6] = proto
		binary.BigEndian.PutUint16(header[4:6], uint16(len(payload))) // #nosec G115 -- fixed small synthetic packet.
	} else {
		header[9] = proto
		binary.BigEndian.PutUint16(header[2:4], uint16(len(header)+len(payload))) // #nosec G115 -- fixed small synthetic packet.
		binary.BigEndian.PutUint16(header[10:12], packetChecksum(header))
	}
	return append(append(ether, header...), payload...)
}
