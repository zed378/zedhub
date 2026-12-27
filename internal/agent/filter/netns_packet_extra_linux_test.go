//go:build linux

package filter

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"golang.org/x/sys/unix"
)

const (
	extraPacketChildEnv = "ZEDHUB_NFT_EXTRA_CHILD"
	extraPacketPeerEnv  = "ZEDHUB_NFT_EXTRA_PEER"
	extraPacketFrameEnv = "ZEDHUB_NFT_EXTRA_FRAME"
	extraPacketTable    = "zhlab-pktext"
	extraAgentIF        = "zhlab-a"
	extraPeerIF         = "zhlab-b"
)

// TestAB03_AB11_NFTPacketMatrix exercises the remaining ADR-055/056 packet
// matrix cases in an isolated zhlab- namespace pair on a veth: IPv4 DF positive
// control, multi-header IPv6 extension chains, ICMPv4/ICMPv6 error classes
// (including errors quoting a live flow), truncated echo headers, live4/live6
// 2,048-entry capacity bounds, and 5-second non-refreshing live-set expiry.
func TestAB03_AB11_NFTPacketMatrix(t *testing.T) {
	if os.Getenv("ZEDHUB_TEST_NFT_PACKETS") != "1" {
		t.Skip("set ZEDHUB_TEST_NFT_PACKETS=1 for root-only packet tests")
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit packet test requires root")
	}
	if ns := os.Getenv(extraPacketChildEnv); ns != "" {
		packetIdentity(t, ns)
		if frame := os.Getenv(extraPacketFrameEnv); frame != "" {
			packetInject(t, frame)
			return
		}
		extraPacketCases(t, ns, os.Getenv(extraPacketPeerEnv))
		return
	}
	for _, tool := range []string{"ip", "nft", "sysctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}
	agent := fmt.Sprintf("zhlab-pktext-%d-a", os.Getpid())
	peer := fmt.Sprintf("zhlab-pktext-%d-b", os.Getpid())
	for _, ns := range []string{agent, peer} {
		packetCommand(t, "ip", "netns", "add", ns)
		// P1-09: register after each successful creation so partial setup cleans up.
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if out, err := exec.CommandContext(ctx, "ip", "netns", "del", ns).CombinedOutput(); err != nil {
				t.Errorf("delete owned namespace %s: %v: %s", ns, err, out)
			}
		})
	}
	// P1-09 shared-host isolation: both veth ends are created inside the owned namespace.
	packetNS(t, agent, "ip", "link", "add", extraAgentIF, "type", "veth", "peer", "name", extraPeerIF)
	packetNS(t, agent, "ip", "link", "set", extraPeerIF, "netns", peer)
	for i, ns := range []string{agent, peer} {
		ifname := []string{extraAgentIF, extraPeerIF}[i]
		mac := []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}[i]
		packetNS(t, ns, "sysctl", "-qw", "net.ipv6.conf."+ifname+".router_solicitations=0",
			"net.ipv6.conf."+ifname+".accept_dad=0", "net.ipv6.conf."+ifname+".autoconf=0")
		packetNS(t, ns, "ip", "link", "set", ifname, "addrgenmode", "none")
		packetNS(t, ns, "ip", "link", "set", ifname, "address", mac)
		packetNS(t, ns, "ip", "link", "set", "lo", "up")
		packetNS(t, ns, "ip", "link", "set", ifname, "up")
		addresses := []string{"100.64.0.1/24", "fd00:db8::1/64"}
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
			remote = []string{"100.64.0.1", "fd00:db8::1"}
			remoteMAC = "02:00:00:00:00:01"
		}
		// ADR-055 rejects IPv6 NS/NA on the overlay; permanent neighbors avoid
		// neighbor resolution traffic perturbing nft drop counters.
		for _, addr := range remote {
			packetNS(t, ns, "ip", "neigh", "replace", addr, "lladdr", remoteMAC, "nud", "permanent", "dev", ifname)
		}
	}
	// AB-11: all expected replies are injected explicitly. Suppress both kernels'
	// auto-replies so peer replies cannot alter echo_in and an agent reply to
	// the ingress positive control cannot race the next echo_out baseline.
	for _, ns := range []string{agent, peer} {
		packetNS(t, ns, "sysctl", "-qw", "net.ipv4.icmp_echo_ignore_all=1", "net.ipv6.icmp.echo_ignore_all=1")
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// #nosec G204 -- P1-09 test-only self re-execution inside owned zhlab- namespace.
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", agent, executable,
		"-test.run=^TestAB03_AB11_NFTPacketMatrix$", "-test.v", "-test.timeout=85s")
	cmd.Env = append(os.Environ(), extraPacketChildEnv+"="+agent, extraPacketPeerEnv+"="+peer)
	out, err := cmd.CombinedOutput()
	t.Logf("namespace extra packet tests:\n%s", out)
	if err != nil {
		t.Fatalf("extra packet child: %v", err)
	}
}

func extraPacketCases(t *testing.T, ns, peer string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	m, err := NewManager(Config{TableName: extraPacketTable, InterfaceName: extraAgentIF})
	if err != nil {
		t.Fatal(err)
	}
	policy := fixturePolicy()
	if err := m.EnsureClosedTable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := m.ReplaceSets(ctx, policy); err != nil {
		t.Fatal(err)
	}
	packetIdentity(t, ns)
	if err := m.OpenGate(ctx, 60*time.Second); err != nil {
		t.Fatal(err)
	}

	v4Sock := openRawEgressV4(t, extraAgentIF)
	v6Sock := openRawEgressV6(t, extraAgentIF)

	t.Run("AB03_AB11_IPv4DFPositiveControl", func(t *testing.T) {
		before := mustReadSnapshot(t, ctx, m, policy)
		// AB-11: require one accept per DF packet, not stable aggregate fragment
		// drops. IPv6 multicast reports can carry Hop-by-Hop headers and hit the
		// same pre_frag/out_frag counters despite DAD/RS being disabled. Only
		// this sequential injector sends grant-matching echo traffic here.
		// Ingress DF-only (0x4000, frag-off & 0x3fff == 0) from grant_in4 peer.
		extraPacketTransmit(t, peer, buildEthernetV4(2, 1, 0x4000, 1, buildICMPEcho(8, 0, 0xdf01, 1, false, 0, 0)))
		afterIn := waitForAcceptDelta(t, ctx, m, policy, "echo_in", before.Diagnostics.ChainAccepts["echo_in"]+1)
		if afterIn.Diagnostics.ChainAccepts["echo_in"] != before.Diagnostics.ChainAccepts["echo_in"]+1 {
			t.Fatal("expected exactly one IPv4 DF-only ingress accept")
		}

		// Egress DF-only from self to grant_out4 peer, followed by matched reply.
		egressPkt := buildIPv4Packet(1, 3, 0x4000, 1, buildICMPEcho(8, 0, 0xdf02, 1, false, 0, 0))
		sendEgressV4(t, v4Sock, 3, egressPkt, false)
		afterOut := waitForAcceptDelta(t, ctx, m, policy, "echo_out", afterIn.Diagnostics.ChainAccepts["echo_out"]+1)
		if afterOut.Diagnostics.ChainAccepts["echo_out"] != afterIn.Diagnostics.ChainAccepts["echo_out"]+1 {
			t.Fatal("expected exactly one IPv4 DF-only egress accept")
		}
		if afterOut.Live4Count != before.Live4Count+1 {
			t.Fatalf("expected live4 count %d after DF egress, got %d", before.Live4Count+1, afterOut.Live4Count)
		}

		// AB-11 regression: deterministically perturb the shared pre_frag
		// counter between the baseline and DF reply, as unrelated IPv6 traffic
		// can do. The extension packet must drop and cannot satisfy echo_in.
		noise := append(extPadHeader(58), buildICMPEcho(128, 0, 0xdf03, 1, true, 2, 1)...)
		extraPacketTransmit(t, peer, buildEthernetV6(2, 1, 0, noise))
		afterNoise := waitForDropDelta(t, ctx, m, policy, "pre_frag", afterOut.Diagnostics.ChainDrops["pre_frag"]+1)
		if afterNoise.Diagnostics.ChainAccepts["echo_in"] != afterOut.Diagnostics.ChainAccepts["echo_in"] {
			t.Fatal("IPv6 extension traffic incremented echo_in accept counter")
		}

		extraPacketTransmit(t, peer, buildEthernetV4(3, 1, 0x4000, 1, buildICMPEcho(0, 0, 0xdf02, 1, false, 0, 0)))
		afterReply := waitForAcceptDelta(t, ctx, m, policy, "echo_in", afterOut.Diagnostics.ChainAccepts["echo_in"]+1)
		if afterReply.Diagnostics.ChainAccepts["echo_in"] != afterOut.Diagnostics.ChainAccepts["echo_in"]+1 {
			t.Fatal("expected exactly one IPv4 DF-only reply accept")
		}
	})

	t.Run("AB11_IPv6MultipleExtensionHeaders", func(t *testing.T) {
		icmpReq := buildICMPEcho(128, 0, 0x6e01, 1, true, 2, 1)
		// Every case uses grant_in6 peer (2 -> 1) so rejection proves pre_frag
		// rejects all IPv6 extension-header chains (ADR-055).
		cases := []struct {
			name string
			base byte
			ext  []byte
		}{
			{
				name: "HopByHop_FragmentAtomic",
				base: 0,
				ext:  append(extPadHeader(44), extFragHeader(58, 0, false)...),
			},
			{
				name: "HopByHop_FragmentNonInitial",
				base: 0,
				ext:  append(extPadHeader(44), extFragHeader(58, 1, false)...),
			},
			{
				name: "HopByHop_Routing_DestOpts",
				base: 0,
				ext:  append(append(extPadHeader(43), extRoutingHeader(60)...), extPadHeader(58)...),
			},
			{
				name: "DestOpts_Only",
				base: 60,
				ext:  extPadHeader(58),
			},
			{
				name: "Fragment_DestOpts",
				base: 44,
				ext:  append(extFragHeader(60, 0, true), extPadHeader(58)...),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				before := mustReadSnapshot(t, ctx, m, policy)
				payload := append(append([]byte(nil), tc.ext...), icmpReq...)
				extraPacketTransmit(t, peer, buildEthernetV6(2, 1, tc.base, payload))
				waitForDropDelta(t, ctx, m, policy, "pre_frag", before.Diagnostics.ChainDrops["pre_frag"]+1)
			})
		}

		t.Run("Egress_HopByHop_DestOpts", func(t *testing.T) {
			before := mustReadSnapshot(t, ctx, m, policy)
			ext := append(extPadHeader(60), extPadHeader(58)...)
			payload := append(ext, buildICMPEcho(128, 0, 0x6e02, 1, true, 1, 3)...)
			pkt := buildIPv6Packet(1, 3, 0, payload)
			sendEgressV6(t, v6Sock, 3, pkt, true)
			waitForDropDelta(t, ctx, m, policy, "out_frag", before.Diagnostics.ChainDrops["out_frag"]+1)
		})
	})

	t.Run("AB11_ICMPv4Errors", func(t *testing.T) {
		resetLiveSets(t, ctx, m, ns, 60*time.Second)
		before := mustReadSnapshot(t, ctx, m, policy)
		// Establish live4 flow (1 -> 3, id=0x5151, seq=1) to quote inside ICMPv4 errors.
		liveReqICMP := buildICMPEcho(8, 0, 0x5151, 1, false, 0, 0)
		liveReqIP := buildIPv4Packet(1, 3, 0, 1, liveReqICMP)
		sendEgressV4(t, v4Sock, 3, liveReqIP, false)
		waitForAcceptDelta(t, ctx, m, policy, "echo_out", before.Diagnostics.ChainAccepts["echo_out"]+1)
		quoted := liveReqIP[:28] // IPv4 header (20B) + first 8B of live ICMPv4 Echo Request.

		errCases := []struct {
			name     string
			src      byte
			errType  byte
			errCode  byte
			extra32  uint32
			quotePkt []byte
		}{
			{"DestUnreach_Host_GrantedPeer", 2, 3, 1, 0, quoted},
			{"DestUnreach_FragNeeded_LiveFlow", 3, 3, 4, 1280, quoted},
			{"SourceQuench_LiveFlow", 3, 4, 0, 0, quoted},
			{"Redirect_LiveFlow", 3, 5, 1, 0, quoted},
			{"TimeExceeded_LiveFlow", 3, 11, 0, 0, quoted},
			{"ParamProblem_LiveFlow", 2, 12, 0, 0, quoted},
			{"EchoRequest_NonZeroCode", 2, 8, 1, 0, nil},
			{"EchoReply_NonZeroCode", 3, 0, 1, 0, nil},
		}
		for _, tc := range errCases {
			t.Run(tc.name, func(t *testing.T) {
				snap := mustReadSnapshot(t, ctx, m, policy)
				var icmp []byte
				if tc.quotePkt != nil {
					icmp = buildICMPv4Error(tc.errType, tc.errCode, tc.extra32, tc.quotePkt)
				} else {
					icmp = buildICMPEcho(tc.errType, tc.errCode, 0x5151, 1, false, 0, 0)
				}
				extraPacketTransmit(t, peer, buildEthernetV4(tc.src, 1, 0, 1, icmp))
				waitForDropDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainDrops["echo_in"]+1)
				if tc.quotePkt != nil {
					// AB-11: every error class must also fail on local output.
					snap = mustReadSnapshot(t, ctx, m, policy)
					sendEgressV4(t, v4Sock, 3, buildIPv4Packet(1, 3, 0, 1, icmp), true)
					waitForDropDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainDrops["echo_out"]+1)
				}
			})
		}

		t.Run("Egress_DestUnreach_Port", func(t *testing.T) {
			snap := mustReadSnapshot(t, ctx, m, policy)
			icmp := buildICMPv4Error(3, 3, 0, quoted)
			sendEgressV4(t, v4Sock, 3, buildIPv4Packet(1, 3, 0, 1, icmp), true)
			waitForDropDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainDrops["echo_out"]+1)
		})
	})

	t.Run("AB11_ICMPv6Errors", func(t *testing.T) {
		resetLiveSets(t, ctx, m, ns, 60*time.Second)
		before := mustReadSnapshot(t, ctx, m, policy)
		// Establish live6 flow (1 -> 3, id=0x6161, seq=1) to quote inside ICMPv6 errors.
		liveReqICMP := buildICMPEcho(128, 0, 0x6161, 1, true, 1, 3)
		liveReqIP := buildIPv6Packet(1, 3, 58, liveReqICMP)
		sendEgressV6(t, v6Sock, 3, liveReqIP, false)
		waitForAcceptDelta(t, ctx, m, policy, "echo_out", before.Diagnostics.ChainAccepts["echo_out"]+1)

		errCases := []struct {
			name     string
			src      byte
			errType  byte
			errCode  byte
			extra32  uint32
			quotePkt []byte
		}{
			{"DestUnreach_NoRoute_GrantedPeer", 2, 1, 0, 0, liveReqIP},
			{"PacketTooBig_LiveFlow", 3, 2, 0, 1280, liveReqIP},
			{"TimeExceeded_LiveFlow", 3, 3, 0, 0, liveReqIP},
			{"ParamProblem_LiveFlow", 2, 4, 0, 6, liveReqIP},
			{"EchoRequest_NonZeroCode", 2, 128, 1, 0, nil},
			{"EchoReply_NonZeroCode", 3, 129, 1, 0, nil},
		}
		for _, tc := range errCases {
			t.Run(tc.name, func(t *testing.T) {
				snap := mustReadSnapshot(t, ctx, m, policy)
				var icmp []byte
				if tc.quotePkt != nil {
					icmp = buildICMPv6Error(tc.src, 1, tc.errType, tc.errCode, tc.extra32, tc.quotePkt)
				} else {
					icmp = buildICMPEcho(tc.errType, tc.errCode, 0x6161, 1, true, tc.src, 1)
				}
				extraPacketTransmit(t, peer, buildEthernetV6(tc.src, 1, 58, icmp))
				waitForDropDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainDrops["echo_in"]+1)
				if tc.quotePkt != nil {
					// AB-11: recompute the checksum for the outbound pseudo-header.
					snap = mustReadSnapshot(t, ctx, m, policy)
					out := buildICMPv6Error(1, 3, tc.errType, tc.errCode, tc.extra32, tc.quotePkt)
					sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, out), true)
					waitForDropDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainDrops["echo_out"]+1)
				}
			})
		}

		t.Run("Egress_DestUnreach_Port", func(t *testing.T) {
			snap := mustReadSnapshot(t, ctx, m, policy)
			icmp := buildICMPv6Error(1, 3, 1, 4, 0, liveReqIP)
			sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, icmp), true)
			waitForDropDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainDrops["echo_out"]+1)
		})
	})

	t.Run("AB03_AB11_TruncatedEchoHeaders", func(t *testing.T) {
		resetLiveSets(t, ctx, m, ns, 60*time.Second)

		// Inbound truncated ICMPv4/ICMPv6 payloads:
		// - 0B and 1B requests fail echo_in type/code matching (missing code/type).
		// - 2B through 7B requests must fail final echo-field extraction (P1-09).
		// - 4B and 7B replies fail echo_in live-tuple id/sequence extraction.
		inCases := []struct {
			name    string
			ipv6    bool
			src     byte
			payload []byte
		}{
			{"In_V4_0Bytes", false, 2, nil},
			{"In_V4_1Byte_Request", false, 2, []byte{8}},
			{"In_V4_2Bytes_Request", false, 2, truncatedICMP(false, 8, 2, 1, 2)},
			{"In_V4_3Bytes_Request", false, 2, truncatedICMP(false, 8, 2, 1, 3)},
			{"In_V4_4Bytes_Request", false, 2, truncatedICMP(false, 8, 2, 1, 4)},
			{"In_V4_5Bytes_Request", false, 2, truncatedICMP(false, 8, 2, 1, 5)},
			{"In_V4_6Bytes_Request", false, 2, truncatedICMP(false, 8, 2, 1, 6)},
			{"In_V4_7Bytes_Request", false, 2, truncatedICMP(false, 8, 2, 1, 7)},
			{"In_V4_4Bytes_Reply", false, 3, truncatedICMP(false, 0, 3, 1, 4)},
			{"In_V4_7Bytes_Reply", false, 3, truncatedICMP(false, 0, 3, 1, 7)},
			{"In_V6_0Bytes", true, 2, nil},
			{"In_V6_1Byte_Request", true, 2, []byte{128}},
			{"In_V6_2Bytes_Request", true, 2, truncatedICMP(true, 128, 2, 1, 2)},
			{"In_V6_3Bytes_Request", true, 2, truncatedICMP(true, 128, 2, 1, 3)},
			{"In_V6_4Bytes_Request", true, 2, truncatedICMP(true, 128, 2, 1, 4)},
			{"In_V6_5Bytes_Request", true, 2, truncatedICMP(true, 128, 2, 1, 5)},
			{"In_V6_6Bytes_Request", true, 2, truncatedICMP(true, 128, 2, 1, 6)},
			{"In_V6_7Bytes_Request", true, 2, truncatedICMP(true, 128, 2, 1, 7)},
			{"In_V6_4Bytes_Reply", true, 3, truncatedICMP(true, 129, 3, 1, 4)},
			{"In_V6_7Bytes_Reply", true, 3, truncatedICMP(true, 129, 3, 1, 7)},
		}
		for _, tc := range inCases {
			t.Run(tc.name, func(t *testing.T) {
				snap := mustReadSnapshot(t, ctx, m, policy)
				var frame []byte
				if tc.ipv6 {
					frame = buildEthernetV6(tc.src, 1, 58, tc.payload)
				} else {
					frame = buildEthernetV4(tc.src, 1, 0, 1, tc.payload)
				}
				extraPacketTransmit(t, peer, frame)
				after := waitForDropDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainDrops["echo_in"]+1)
				if after.Diagnostics.ChainAccepts["echo_in"] != snap.Diagnostics.ChainAccepts["echo_in"] {
					t.Fatal("truncated ingress incremented echo_in accept counter")
				}
			})
		}

		// AB-11: the header guard must admit even the shortest complete header,
		// including both ends of the valid sequence range (P1-09 section 10).
		for _, ipv6 := range []bool{false, true} {
			for _, seq := range []uint16{0, 65535} {
				t.Run(fmt.Sprintf("In_IPv6_%t_8Bytes_Seq_%d", ipv6, seq), func(t *testing.T) {
					snap := mustReadSnapshot(t, ctx, m, policy)
					typ := byte(8)
					if ipv6 {
						typ = 128
					}
					p := buildICMPEcho(typ, 0, 0x7777, seq, ipv6, 2, 1)[:8]
					p[2], p[3] = 0, 0
					var frame []byte
					if ipv6 {
						binary.BigEndian.PutUint16(p[2:4], icmpv6Checksum(2, 1, p))
						frame = buildEthernetV6(2, 1, 58, p)
					} else {
						binary.BigEndian.PutUint16(p[2:4], packetChecksum(p))
						frame = buildEthernetV4(2, 1, 0, 1, p)
					}
					extraPacketTransmit(t, peer, frame)
					waitForAcceptDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainAccepts["echo_in"]+1)
				})
			}
		}

		// Outbound truncated Echo Requests fail echo_out id/sequence extraction and
		// never add partial entries to live4/live6.
		outCases := []struct {
			name    string
			ipv6    bool
			payload []byte
		}{
			{"Out_V4_1Byte_Request", false, []byte{8}},
			{"Out_V4_4Bytes_Request", false, truncatedICMP(false, 8, 1, 3, 4)},
			{"Out_V4_7Bytes_Request", false, truncatedICMP(false, 8, 1, 3, 7)},
			{"Out_V6_1Byte_Request", true, []byte{128}},
			{"Out_V6_4Bytes_Request", true, truncatedICMP(true, 128, 1, 3, 4)},
			{"Out_V6_7Bytes_Request", true, truncatedICMP(true, 128, 1, 3, 7)},
		}
		for _, tc := range outCases {
			t.Run(tc.name, func(t *testing.T) {
				snap := mustReadSnapshot(t, ctx, m, policy)
				if tc.ipv6 {
					sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, tc.payload), true)
				} else {
					sendEgressV4(t, v4Sock, 3, buildIPv4Packet(1, 3, 0, 1, tc.payload), true)
				}
				after := waitForDropDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainDrops["echo_out"]+1)
				if after.Live4Count != 0 || after.Live6Count != 0 {
					t.Fatalf("truncated egress request populated live set: live4=%d live6=%d", after.Live4Count, after.Live6Count)
				}
			})
		}
	})

	// ADR-043/055 / AB-11: reply permission uses an address pair, so require
	// the complete header separately before accepting a locally generated reply.
	t.Run("AB11_OutboundReplyHeaders", func(t *testing.T) {
		for _, ipv6 := range []bool{false, true} {
			for length := 2; length <= 8; length++ {
				for _, seq := range []uint16{0, 65535} {
					t.Run(fmt.Sprintf("IPv6_%t_Bytes_%d_Seq_%d", ipv6, length, seq), func(t *testing.T) {
						snap := mustReadSnapshot(t, ctx, m, policy)
						typ := byte(0)
						if ipv6 {
							typ = 129
						}
						p := buildICMPEcho(typ, 0, 0x7777, seq, ipv6, 1, 2)[:length]
						if length >= 4 {
							p[2], p[3] = 0, 0
							if ipv6 {
								binary.BigEndian.PutUint16(p[2:4], icmpv6Checksum(1, 2, p))
							} else {
								binary.BigEndian.PutUint16(p[2:4], packetChecksum(p))
							}
						}
						if ipv6 {
							sendEgressV6(t, v6Sock, 2, buildIPv6Packet(1, 2, 58, p), length < 8)
						} else {
							sendEgressV4(t, v4Sock, 2, buildIPv4Packet(1, 2, 0, 1, p), length < 8)
						}
						if length == 8 {
							waitForAcceptDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainAccepts["echo_out"]+1)
						} else {
							after := waitForDropDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainDrops["echo_out"]+1)
							if after.Diagnostics.ChainAccepts["echo_out"] != snap.Diagnostics.ChainAccepts["echo_out"] {
								t.Fatal("truncated outbound reply incremented echo_out accept counter")
							}
						}
					})
				}
			}
		}
	})

	t.Run("AB11_LiveSetCapacity", func(t *testing.T) {
		resetLiveSets(t, ctx, m, ns, 60*time.Second)

		// Fill both live4 and live6 to 2,048 entries (4,096 combined) in one burst
		// well inside the 5-second live timeout.
		for seq := 1; seq <= LiveSetMaxEntriesPerFamily; seq++ {
			s := uint16(seq) // #nosec G115 -- seq bounded by LiveSetMaxEntriesPerFamily (2048).
			sendEgressV4(t, v4Sock, 3, buildIPv4Packet(1, 3, 0, 1, buildICMPEcho(8, 0, 0x1000, s, false, 0, 0)), false)
			sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, buildICMPEcho(128, 0, 0x2000, s, true, 1, 3)), false)
			if seq%256 == 0 {
				time.Sleep(time.Millisecond)
			}
		}

		fullSnap := mustReadSnapshot(t, ctx, m, policy)
		if fullSnap.Live4Count != LiveSetMaxEntriesPerFamily || fullSnap.Live6Count != LiveSetMaxEntriesPerFamily {
			t.Fatalf("expected full live sets (%d/%d), got live4=%d live6=%d",
				LiveSetMaxEntriesPerFamily, LiveSetMaxEntriesPerFamily, fullSnap.Live4Count, fullSnap.Live6Count)
		}

		// 2,049th distinct tuple per family must fail closed (drop, no eviction).
		sendEgressV4(t, v4Sock, 3, buildIPv4Packet(1, 3, 0, 1, buildICMPEcho(8, 0, 0x1000, LiveSetMaxEntriesPerFamily+1, false, 0, 0)), true)
		sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, buildICMPEcho(128, 0, 0x2000, LiveSetMaxEntriesPerFamily+1, true, 1, 3)), true)
		afterOverflow := waitForDropDelta(t, ctx, m, policy, "echo_out", fullSnap.Diagnostics.ChainDrops["echo_out"]+2)
		if afterOverflow.Diagnostics.ChainAccepts["echo_out"] != fullSnap.Diagnostics.ChainAccepts["echo_out"] {
			t.Fatal("over-capacity request incremented echo_out accept counter")
		}
		if afterOverflow.Live4Count != LiveSetMaxEntriesPerFamily || afterOverflow.Live6Count != LiveSetMaxEntriesPerFamily {
			t.Fatalf("unexpected live set count after overflow: live4=%d live6=%d", afterOverflow.Live4Count, afterOverflow.Live6Count)
		}

		// Existing entry #1 remains usable; rejected #2049 reply drops.
		extraPacketTransmit(t, peer, buildEthernetV4(3, 1, 0, 1, buildICMPEcho(0, 0, 0x1000, 1, false, 0, 0)))
		extraPacketTransmit(t, peer, buildEthernetV6(3, 1, 58, buildICMPEcho(129, 0, 0x2000, 1, true, 3, 1)))
		afterUsable := waitForAcceptDelta(t, ctx, m, policy, "echo_in", afterOverflow.Diagnostics.ChainAccepts["echo_in"]+2)

		extraPacketTransmit(t, peer, buildEthernetV4(3, 1, 0, 1, buildICMPEcho(0, 0, 0x1000, LiveSetMaxEntriesPerFamily+1, false, 0, 0)))
		extraPacketTransmit(t, peer, buildEthernetV6(3, 1, 58, buildICMPEcho(129, 0, 0x2000, LiveSetMaxEntriesPerFamily+1, true, 3, 1)))
		waitForDropDelta(t, ctx, m, policy, "echo_in", afterUsable.Diagnostics.ChainDrops["echo_in"]+2)

		// Verify no cross-family quota borrowing when live4 is empty and live6 is full.
		resetLiveSets(t, ctx, m, ns, 60*time.Second)
		for seq := 1; seq <= LiveSetMaxEntriesPerFamily; seq++ {
			s := uint16(seq) // #nosec G115 -- seq bounded by LiveSetMaxEntriesPerFamily (2048).
			sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, buildICMPEcho(128, 0, 0x2100, s, true, 1, 3)), false)
			if seq%256 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
		v6Full := mustReadSnapshot(t, ctx, m, policy)
		if v6Full.Live4Count != 0 || v6Full.Live6Count != LiveSetMaxEntriesPerFamily {
			t.Fatalf("expected live4=0 live6=%d, got live4=%d live6=%d", LiveSetMaxEntriesPerFamily, v6Full.Live4Count, v6Full.Live6Count)
		}
		sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, buildICMPEcho(128, 0, 0x2100, LiveSetMaxEntriesPerFamily+1, true, 1, 3)), true)
		waitForDropDelta(t, ctx, m, policy, "echo_out", v6Full.Diagnostics.ChainDrops["echo_out"]+1)
	})

	t.Run("AB11_LiveSet5sNonRefreshingExpiry", func(t *testing.T) {
		resetLiveSets(t, ctx, m, ns, 60*time.Second)
		before := mustReadSnapshot(t, ctx, m, policy)

		tStart := time.Now()
		sendEgressV4(t, v4Sock, 3, buildIPv4Packet(1, 3, 0, 1, buildICMPEcho(8, 0, 0x4444, 1, false, 0, 0)), false)
		sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, buildICMPEcho(128, 0, 0x4444, 1, true, 1, 3)), false)
		tInserted := time.Now()
		snap := waitForAcceptDelta(t, ctx, m, policy, "echo_out", before.Diagnostics.ChainAccepts["echo_out"]+2)

		// Reply #1 soon after insertion: allowed.
		extraPacketTransmit(t, peer, buildEthernetV4(3, 1, 0, 1, buildICMPEcho(0, 0, 0x4444, 1, false, 0, 0)))
		extraPacketTransmit(t, peer, buildEthernetV6(3, 1, 58, buildICMPEcho(129, 0, 0x4444, 1, true, 3, 1)))
		snap = waitForAcceptDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainAccepts["echo_in"]+2)

		// Wait to 2.5s and resend the identical request; add @live* must NOT extend
		// the 5-second insertion deadline (ADR-056).
		sleepUntil(t, ctx, tStart.Add(2500*time.Millisecond))
		sendEgressV4(t, v4Sock, 3, buildIPv4Packet(1, 3, 0, 1, buildICMPEcho(8, 0, 0x4444, 1, false, 0, 0)), false)
		sendEgressV6(t, v6Sock, 3, buildIPv6Packet(1, 3, 58, buildICMPEcho(128, 0, 0x4444, 1, true, 1, 3)), false)
		snap = waitForAcceptDelta(t, ctx, m, policy, "echo_out", snap.Diagnostics.ChainAccepts["echo_out"]+2)

		// Reply #2 (duplicate within original 5s window): allowed.
		extraPacketTransmit(t, peer, buildEthernetV4(3, 1, 0, 1, buildICMPEcho(0, 0, 0x4444, 1, false, 0, 0)))
		extraPacketTransmit(t, peer, buildEthernetV6(3, 1, 58, buildICMPEcho(129, 0, 0x4444, 1, true, 3, 1)))
		snap = waitForAcceptDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainAccepts["echo_in"]+2)

		// Reply #3 at ~3.8s (just before 5s deadline): still allowed.
		sleepUntil(t, ctx, tStart.Add(3800*time.Millisecond))
		extraPacketTransmit(t, peer, buildEthernetV4(3, 1, 0, 1, buildICMPEcho(0, 0, 0x4444, 1, false, 0, 0)))
		extraPacketTransmit(t, peer, buildEthernetV6(3, 1, 58, buildICMPEcho(129, 0, 0x4444, 1, true, 3, 1)))
		snap = waitForAcceptDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainAccepts["echo_in"]+2)

		// Reply #4 at 5.2s after insertion (past 5s original timeout, well before
		// 7.5s if the duplicate request had refreshed it, and before 1s GC finishes):
		// kernel lookup must enforce expiry immediately and drop both replies.
		sleepUntil(t, ctx, tInserted.Add(5200*time.Millisecond))
		extraPacketTransmit(t, peer, buildEthernetV4(3, 1, 0, 1, buildICMPEcho(0, 0, 0x4444, 1, false, 0, 0)))
		extraPacketTransmit(t, peer, buildEthernetV6(3, 1, 58, buildICMPEcho(129, 0, 0x4444, 1, true, 3, 1)))
		afterExpiry := waitForDropDelta(t, ctx, m, policy, "echo_in", snap.Diagnostics.ChainDrops["echo_in"]+2)
		if afterExpiry.Diagnostics.ChainAccepts["echo_in"] != snap.Diagnostics.ChainAccepts["echo_in"] {
			t.Fatal("expired live entry accepted reply after 5s timeout")
		}

		// After 1s GC interval (6.4s total), verify storage is reclaimed.
		sleepUntil(t, ctx, tInserted.Add(6400*time.Millisecond))
		afterGC := mustReadSnapshot(t, ctx, m, policy)
		if afterGC.Live4Count != 0 || afterGC.Live6Count != 0 {
			t.Fatalf("expected live sets reclaimed by GC, got live4=%d live6=%d", afterGC.Live4Count, afterGC.Live6Count)
		}
	})
}

func resetLiveSets(t *testing.T, ctx context.Context, m *NFTManager, ns string, ttl time.Duration) {
	t.Helper()
	packetIdentity(t, ns)
	if err := m.CloseGate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.FlushLiveSets(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenGate(ctx, ttl); err != nil {
		t.Fatal(err)
	}
}

func mustReadSnapshot(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy) *TableSnapshot {
	t.Helper()
	return mustReadGateSnapshot(t, ctx, m, policy, extraAgentIF)
}

// mustReadGateSnapshot takes the interface the gate must hold; "" is closed.
func mustReadGateSnapshot(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy, gateIF string) *TableSnapshot {
	t.Helper()
	if _, err := m.VerifyStaticSets(ctx, policy, gateIF); err != nil {
		t.Fatal(err)
	}
	// Production never lists the sets that packets fill; the tests count the echo ones.
	snap, exists, err := m.readbackLocked(ctx, "live4", "live6", "gate_open")
	if err != nil || !exists {
		t.Fatalf("read echo sets: exists=%v err=%v", exists, err)
	}
	return snap
}

func waitForDropDelta(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy, chain string, target uint64) *TableSnapshot {
	t.Helper()
	return waitForCounter(t, ctx, m, policy, chain, target, false)
}

func waitForAcceptDelta(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy, chain string, target uint64) *TableSnapshot {
	t.Helper()
	return waitForCounter(t, ctx, m, policy, chain, target, true)
}

func waitForCounter(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy, chain string, target uint64, accept bool) *TableSnapshot {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		snap := mustReadSnapshot(t, ctx, m, policy)
		got := snap.Diagnostics.ChainDrops[chain]
		if accept {
			got = snap.Diagnostics.ChainAccepts[chain]
		}
		if got >= target {
			return snap
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-deadline.C:
			kind := "drop"
			if accept {
				kind = "accept"
			}
			t.Fatalf("chain %s %s counter reached %d, expected >= %d", chain, kind, got, target)
		case <-tick.C:
		}
	}
}

func sleepUntil(t *testing.T, ctx context.Context, target time.Time) {
	t.Helper()
	d := time.Until(target)
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
}

func extraPacketTransmit(t *testing.T, peer string, frame []byte) {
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
	// #nosec G204 -- P1-09 test-only frame injection inside owned zhlab- namespace.
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", peer, executable,
		"-test.run=^TestAB03_AB11_NFTPacketMatrix$", "-test.timeout=2s")
	cmd.Env = append(os.Environ(), extraPacketChildEnv+"="+peer, extraPacketFrameEnv+"="+hex.EncodeToString(frame))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("inject frame: %v: %s", err, out)
	}
}

func openRawEgressV4(t *testing.T, ifname string) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		t.Fatalf("raw v4 socket: %v", err)
	}
	t.Cleanup(func() {
		if cErr := unix.Close(fd); cErr != nil {
			t.Errorf("close raw v4 socket: %v", cErr)
		}
	})
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
		t.Fatalf("IP_HDRINCL: %v", err)
	}
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname); err != nil {
		t.Fatalf("SO_BINDTODEVICE v4: %v", err)
	}
	return fd
}

func openRawEgressV6(t *testing.T, ifname string) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		t.Fatalf("raw v6 socket: %v", err)
	}
	t.Cleanup(func() {
		if cErr := unix.Close(fd); cErr != nil {
			t.Errorf("close raw v6 socket: %v", cErr)
		}
	})
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1); err != nil {
		t.Fatalf("IPV6_HDRINCL: %v", err)
	}
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname); err != nil {
		t.Fatalf("SO_BINDTODEVICE v6: %v", err)
	}
	return fd
}

func sendEgressV4(t *testing.T, fd int, dstByte byte, pkt []byte, expectDrop bool) {
	t.Helper()
	sa := &unix.SockaddrInet4{Addr: [4]byte{100, 64, 0, dstByte}}
	err := unix.Sendto(fd, pkt, 0, sa)
	if expectDrop {
		// Linux NF_INET_LOCAL_OUT returns EPERM when nftables drops on hook output.
		if err != nil && !errors.Is(err, unix.EPERM) {
			t.Fatalf("egress v4 send (expect drop): %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("egress v4 send: %v", err)
	}
}

func sendEgressV6(t *testing.T, fd int, dstByte byte, pkt []byte, expectDrop bool) {
	t.Helper()
	dst := netip.MustParseAddr("fd00:db8::").As16()
	dst[15] = dstByte
	sa := &unix.SockaddrInet6{Addr: dst}
	err := unix.Sendto(fd, pkt, 0, sa)
	if expectDrop {
		if err != nil && !errors.Is(err, unix.EPERM) {
			t.Fatalf("egress v6 send (expect drop): %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("egress v6 send: %v", err)
	}
}

func buildEthernetV4(src, dst byte, flagsFragOff uint16, proto byte, payload []byte) []byte {
	ether := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00}
	return append(ether, buildIPv4Packet(src, dst, flagsFragOff, proto, payload)...)
}

func buildEthernetV6(src, dst, nextHdr byte, payload []byte) []byte {
	ether := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x86, 0xdd}
	return append(ether, buildIPv6Packet(src, dst, nextHdr, payload)...)
}

func buildIPv4Packet(src, dst byte, flagsFragOff uint16, proto byte, payload []byte) []byte {
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	hdr[4], hdr[5] = 0x12, 0x34
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(hdr)+len(payload))) // #nosec G115 -- fixed small synthetic packet.
	binary.BigEndian.PutUint16(hdr[6:8], flagsFragOff)
	hdr[8] = 64
	hdr[9] = proto
	copy(hdr[12:16], []byte{100, 64, 0, src})
	copy(hdr[16:20], []byte{100, 64, 0, dst})
	binary.BigEndian.PutUint16(hdr[10:12], packetChecksum(hdr))
	return append(hdr, payload...)
}

func buildIPv6Packet(srcByte, dstByte, nextHdr byte, payload []byte) []byte {
	hdr := make([]byte, 40)
	hdr[0] = 0x60
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(payload))) // #nosec G115 -- fixed small synthetic packet.
	hdr[6] = nextHdr
	hdr[7] = 64
	src := netip.MustParseAddr("fd00:db8::").As16()
	dst := netip.MustParseAddr("fd00:db8::").As16()
	src[15], dst[15] = srcByte, dstByte
	copy(hdr[8:24], src[:])
	copy(hdr[24:40], dst[:])
	return append(hdr, payload...)
}

func buildICMPEcho(typ, code byte, id, seq uint16, ipv6 bool, srcByte, dstByte byte) []byte {
	p := make([]byte, 16)
	p[0] = typ
	p[1] = code
	binary.BigEndian.PutUint16(p[4:6], id)
	binary.BigEndian.PutUint16(p[6:8], seq)
	copy(p[8:], "zhlabpkt")
	if ipv6 {
		binary.BigEndian.PutUint16(p[2:4], icmpv6Checksum(srcByte, dstByte, p))
	} else {
		binary.BigEndian.PutUint16(p[2:4], packetChecksum(p))
	}
	return p
}

func buildICMPv4Error(typ, code byte, restOfHdr uint32, quoted []byte) []byte {
	p := make([]byte, 8+len(quoted))
	p[0] = typ
	p[1] = code
	binary.BigEndian.PutUint32(p[4:8], restOfHdr)
	copy(p[8:], quoted)
	binary.BigEndian.PutUint16(p[2:4], packetChecksum(p))
	return p
}

func buildICMPv6Error(srcByte, dstByte, typ, code byte, restOfHdr uint32, quoted []byte) []byte {
	p := make([]byte, 8+len(quoted))
	p[0] = typ
	p[1] = code
	binary.BigEndian.PutUint32(p[4:8], restOfHdr)
	copy(p[8:], quoted)
	binary.BigEndian.PutUint16(p[2:4], icmpv6Checksum(srcByte, dstByte, p))
	return p
}

func truncatedICMP(ipv6 bool, typ, srcByte, dstByte byte, length int) []byte {
	full := buildICMPEcho(typ, 0, 0x7777, 0x8888, ipv6, srcByte, dstByte)
	p := append([]byte(nil), full[:length]...)
	if length >= 4 {
		p[2], p[3] = 0, 0
		if ipv6 {
			binary.BigEndian.PutUint16(p[2:4], icmpv6Checksum(srcByte, dstByte, p))
		} else {
			binary.BigEndian.PutUint16(p[2:4], packetChecksum(p))
		}
	}
	return p
}

func icmpv6Checksum(srcByte, dstByte byte, icmp []byte) uint16 {
	src := netip.MustParseAddr("fd00:db8::").As16()
	dst := netip.MustParseAddr("fd00:db8::").As16()
	src[15], dst[15] = srcByte, dstByte
	pseudo := make([]byte, 40+len(icmp))
	copy(pseudo[0:16], src[:])
	copy(pseudo[16:32], dst[:])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(icmp))) // #nosec G115 -- fixed small synthetic packet.
	pseudo[39] = 58
	copy(pseudo[40:], icmp)
	return packetChecksum(pseudo)
}

func extPadHeader(nextHdr byte) []byte {
	return []byte{nextHdr, 0, 1, 4, 0, 0, 0, 0}
}

func extRoutingHeader(nextHdr byte) []byte {
	return []byte{nextHdr, 0, 0, 0, 0, 0, 0, 0}
}

func extFragHeader(nextHdr byte, offsetUnits uint16, more bool) []byte {
	h := make([]byte, 8)
	h[0] = nextHdr
	val := offsetUnits << 3
	if more {
		val |= 1
	}
	binary.BigEndian.PutUint16(h[2:4], val)
	h[4], h[5], h[6], h[7] = 0x12, 0x34, 0x56, 0x78
	return h
}
