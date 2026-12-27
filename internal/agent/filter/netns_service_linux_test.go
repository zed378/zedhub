//go:build linux

package filter

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

const (
	svcPacketChildEnv = "ZEDHUB_NFT_SVC_CHILD"
	svcPacketPeerEnv  = "ZEDHUB_NFT_SVC_PEER"
	svcPacketFrameEnv = "ZEDHUB_NFT_SVC_FRAME"
	svcPacketTable    = "zhlab-svc"
	svcAgentIF        = extraAgentIF // packetInject and mustReadSnapshot bind zhlab-b / zhlab-a.
	svcPeerIF         = extraPeerIF

	tcpFlagFIN byte = 0x01
	tcpFlagSYN byte = 0x02
	tcpFlagRST byte = 0x04
	tcpFlagACK byte = 0x10
)

type svcStep struct {
	name          string
	ipv6          bool
	egress        bool
	dst           byte
	pkt           []byte
	chain         string
	accept        bool
	noAcceptChain string
	gateClosed    bool
}

// TestAB03_AB11_NFTServicePackets verifies the ADR-204 TCP and UDP rules on a
// real Linux kernel inside two owned namespaces with no filter on the peer.
func TestAB03_AB11_NFTServicePackets(t *testing.T) {
	if os.Getenv("ZEDHUB_TEST_NFT_PACKETS") != "1" {
		t.Skip("set ZEDHUB_TEST_NFT_PACKETS=1 for root-only packet tests")
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit service packet test requires root")
	}
	if ns := os.Getenv(svcPacketChildEnv); ns != "" {
		packetIdentity(t, ns)
		if frame := os.Getenv(svcPacketFrameEnv); frame != "" {
			packetInject(t, frame)
			return
		}
		svcPacketCases(t, ns, os.Getenv(svcPacketPeerEnv))
		return
	}
	for _, tool := range []string{"ip", "nft", "sysctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}
	agent := fmt.Sprintf("zhlab-pktsvc-%d-a", os.Getpid())
	peer := fmt.Sprintf("zhlab-pktsvc-%d-b", os.Getpid())
	for _, ns := range []string{agent, peer} {
		packetCommand(t, "ip", "netns", "add", ns)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if out, err := exec.CommandContext(ctx, "ip", "netns", "del", ns).CombinedOutput(); err != nil {
				t.Errorf("delete owned namespace %s: %v: %s", ns, err, out)
			}
		})
	}
	// Create both veth ends inside the owned namespace for shared-host isolation.
	packetNS(t, agent, "ip", "link", "add", svcAgentIF, "type", "veth", "peer", "name", svcPeerIF)
	packetNS(t, agent, "ip", "link", "set", svcPeerIF, "netns", peer)
	for i, ns := range []string{agent, peer} {
		ifname := []string{svcAgentIF, svcPeerIF}[i]
		mac := []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}[i]
		// Suppress RS/DAD/autoconf and use permanent neighbors so background IPv6
		// discovery traffic does not perturb pre_frag/out_frag counters.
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
		for _, addr := range remote {
			packetNS(t, ns, "ip", "neigh", "replace", addr, "lladdr", remoteMAC, "nud", "permanent", "dev", ifname)
		}
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// #nosec G204 -- P1-09 test-only self re-execution inside owned zhlab- namespace.
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", agent, executable,
		"-test.run=^TestAB03_AB11_NFTServicePackets$", "-test.v", "-test.timeout=55s")
	cmd.Env = append(os.Environ(), svcPacketChildEnv+"="+agent, svcPacketPeerEnv+"="+peer)
	out, err := cmd.CombinedOutput()
	t.Logf("namespace service packet tests:\n%s", out)
	if err != nil {
		t.Fatalf("service packet child: %v", err)
	}
}

func svcPacketCases(t *testing.T, ns, peer string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 52*time.Second)
	defer cancel()
	m, err := NewManager(Config{TableName: svcPacketTable, InterfaceName: svcAgentIF})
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
	v4Sock := openRawEgressV4(t, svcAgentIF)
	v6Sock := openRawEgressV6(t, svcAgentIF)

	run := func(t *testing.T, p admission.FilterPolicy, tc svcStep) {
		t.Helper()
		t.Run(tc.name, func(t *testing.T) {
			runSvcStep(t, ctx, m, p, peer, v4Sock, v6Sock, tc)
		})
	}

	for _, ipv6 := range []bool{false, true} {
		family := "IPv4"
		selfAddr, peer3Addr, flowSet := "100.64.0.1", "100.64.0.3", "tcp_flow4"
		if ipv6 {
			family = "IPv6"
			selfAddr, peer3Addr, flowSet = "fd00:db8::1", "fd00:db8::3", "tcp_flow6"
		}
		t.Run(family, func(t *testing.T) {
			t.Run("Allowed", func(t *testing.T) {
				steps := []svcStep{
					{name: "TCP_SYN_2_to_1_443", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50000, 443, tcpFlagSYN, 5, 0), chain: "tcp_in", accept: true},
					{name: "TCP_SYN_2_to_1_8000", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50001, 8000, tcpFlagSYN, 5, 0), chain: "tcp_in", accept: true},
					{name: "TCP_SYN_2_to_1_8010", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50002, 8010, tcpFlagSYN, 5, 0), chain: "tcp_in", accept: true},
					{name: "UDP_2_to_1_53", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 2, 1, 50003, 53, 8, 0), chain: "udp_in", accept: true},
				}
				for _, tc := range steps {
					run(t, policy, tc)
				}
			})

			t.Run("RefusedInbound", func(t *testing.T) {
				steps := []svcStep{
					{name: "TCP_SYN_2_to_1_442", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50010, 442, tcpFlagSYN, 5, 0), chain: "tcp_in"},
					{name: "TCP_SYN_2_to_1_444", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50011, 444, tcpFlagSYN, 5, 0), chain: "tcp_in"},
					{name: "TCP_SYN_2_to_1_7999", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50012, 7999, tcpFlagSYN, 5, 0), chain: "tcp_in"},
					{name: "TCP_SYN_2_to_1_8011", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50013, 8011, tcpFlagSYN, 5, 0), chain: "tcp_in"},
					{name: "TCP_SYN_2_to_1_53", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50014, 53, tcpFlagSYN, 5, 0), chain: "tcp_in"},
					{name: "UDP_2_to_1_443", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 2, 1, 50015, 443, 8, 0), chain: "udp_in"},
					{name: "TCP_SYN_3_to_1_443", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 50016, 443, tcpFlagSYN, 5, 0), chain: "tcp_in"},
					{name: "TCP_SYN_9_to_1_443", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 9, 1, 50017, 443, tcpFlagSYN, 5, 0), chain: "in_filter"},
					{name: "TCP_SYNFIN_2_to_1_442", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50018, 442, tcpFlagSYN|tcpFlagFIN, 5, 0), chain: "tcp_in"},
				}
				for _, tc := range steps {
					run(t, policy, tc)
				}
			})

			t.Run("UnsolicitedReply", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				steps := []svcStep{
					{name: "TCP_SYNACK_3_22_to_1_40000", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 40000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in"},
					{name: "TCP_ACK_3_22_to_1_40000", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 40000, tcpFlagACK, 5, 0), chain: "tcp_in"},
					{name: "TCP_RST_3_22_to_1_40000", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 40000, tcpFlagRST, 5, 0), chain: "tcp_in"},
					{name: "UDP_3_5000_to_1_40000", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 3, 1, 5000, 40000, 8, 0), chain: "udp_in"},
				}
				for _, tc := range steps {
					run(t, policy, tc)
				}
			})

			t.Run("Flow", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				steps := []svcStep{
					{name: "TCP_Egress_SYN_1_40000_to_3_22", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, 40000, 22, tcpFlagSYN, 5, 0), chain: "tcp_track", accept: true},
					{name: "TCP_Reply_SYNACK_3_22_to_1_40000", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 40000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in", accept: true},
					{name: "TCP_Reply_WrongDport_40001", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 40001, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in"},
					{name: "TCP_Reply_WrongSport_23", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 23, 40000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in"},
					{name: "TCP_Reply_WrongPeer_2", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 22, 40000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in"},
					{name: "TCP_Reverse_SYN_3_22_to_1_40000", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 40000, tcpFlagSYN, 5, 0), chain: "tcp_in"},
					{name: "TCP_Reverse_SYNFIN_3_22_to_1_40000", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 40000, tcpFlagSYN|tcpFlagFIN, 5, 0), chain: "tcp_in"},
					{name: "UDP_Egress_1_40010_to_3_5000", ipv6: ipv6, egress: true, dst: 3, pkt: svcUDPPacket(ipv6, 1, 3, 40010, 5000, 8, 0), chain: "udp_track", accept: true},
					{name: "UDP_Reply_3_5000_to_1_40010", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 3, 1, 5000, 40010, 8, 0), chain: "udp_in", accept: true},
					{name: "UDP_Reply_WrongDport_40011", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 3, 1, 5000, 40011, 8, 0), chain: "udp_in"},
					{name: "UDP_Reply_WrongSport_5001", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 3, 1, 5001, 40010, 8, 0), chain: "udp_in"},
					{name: "UDP_Reply_WrongPeer_2", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 2, 1, 5000, 40010, 8, 0), chain: "udp_in"},
				}
				for _, tc := range steps {
					run(t, policy, tc)
				}
			})

			t.Run("Egress", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				steps := []svcStep{
					{name: "TCP_SYN_1_to_3_23", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, 40020, 23, tcpFlagSYN, 5, 0), chain: "tcp_out"},
					{name: "TCP_SYN_1_to_2_22", ipv6: ipv6, egress: true, dst: 2, pkt: svcTCPPacket(ipv6, 1, 2, 40020, 22, tcpFlagSYN, 5, 0), chain: "tcp_out"},
					{name: "TCP_Reply_SYNACK_1_443_to_2_50000", ipv6: ipv6, egress: true, dst: 2, pkt: svcTCPPacket(ipv6, 1, 2, 443, 50000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_out", accept: true},
					{name: "TCP_SYN_1_443_to_2_50000", ipv6: ipv6, egress: true, dst: 2, pkt: svcTCPPacket(ipv6, 1, 2, 443, 50000, tcpFlagSYN, 5, 0), chain: "tcp_out"},
				}
				for _, tc := range steps {
					run(t, policy, tc)
				}
			})

			t.Run("Headers", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				// Truncated TCP (<20B) and UDP (<8B) fail the urgptr/checksum guards in
				// in_filter and fall through to echo_in's default drop (ADR-204).
				steps := []svcStep{
					{name: "TCP_Cut_4", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50030, 443, tcpFlagSYN, 5, 4), chain: "echo_in", noAcceptChain: "tcp_in"},
					{name: "TCP_Cut_13", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50030, 443, tcpFlagSYN, 5, 13), chain: "echo_in", noAcceptChain: "tcp_in"},
					{name: "TCP_Cut_14", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50030, 443, tcpFlagSYN, 5, 14), chain: "echo_in", noAcceptChain: "tcp_in"},
					{name: "TCP_Cut_19", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50030, 443, tcpFlagSYN, 5, 19), chain: "echo_in", noAcceptChain: "tcp_in"},
					{name: "TCP_Doff_4", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50030, 443, tcpFlagSYN, 4, 0), chain: "tcp_in"},
					{name: "UDP_Cut_4", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 2, 1, 50031, 53, 8, 4), chain: "echo_in", noAcceptChain: "udp_in"},
					{name: "UDP_Cut_7", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 2, 1, 50031, 53, 8, 7), chain: "echo_in", noAcceptChain: "udp_in"},
					{name: "UDP_Length_7", ipv6: ipv6, pkt: svcUDPFrame(ipv6, 2, 1, 50031, 53, 7, 0), chain: "udp_in"},
				}
				if !ipv6 {
					synIn := buildTCPSegment(false, 2, 1, 50032, 443, tcpFlagSYN, 5, 0)
					synOut := buildTCPSegment(false, 1, 3, 40030, 22, tcpFlagSYN, 5, 0)
					steps = append(steps,
						svcStep{name: "IPv4_Options_Ingress", pkt: buildEthernetIPv4Options(2, 1, 6, synIn), chain: "pre_frag", noAcceptChain: "tcp_in"},
						svcStep{name: "IPv4_Options_Egress", egress: true, dst: 3, pkt: buildIPv4OptionsPacket(1, 3, 6, synOut), chain: "out_frag", noAcceptChain: "tcp_track"},
						svcStep{name: "IPv4_FirstFrag_TCP", pkt: buildEthernetV4(2, 1, 0x2000, 6, synIn), chain: "pre_frag", noAcceptChain: "tcp_in"},
						svcStep{name: "IPv4_LastFrag_TCP", pkt: buildEthernetV4(2, 1, 0x0002, 6, synIn), chain: "pre_frag", noAcceptChain: "tcp_in"},
					)
				} else {
					synIn := buildTCPSegment(true, 2, 1, 50032, 443, tcpFlagSYN, 5, 0)
					steps = append(steps,
						svcStep{name: "IPv6_HopByHop_TCP", ipv6: true, pkt: buildEthernetV6(2, 1, 0, append(extPadHeader(6), synIn...)), chain: "pre_frag", noAcceptChain: "tcp_in"},
						svcStep{name: "IPv6_DestOpts_TCP", ipv6: true, pkt: buildEthernetV6(2, 1, 60, append(extPadHeader(6), synIn...)), chain: "pre_frag", noAcceptChain: "tcp_in"},
						svcStep{name: "IPv6_Fragment_TCP", ipv6: true, pkt: buildEthernetV6(2, 1, 44, append(extFragHeader(6, 0, true), synIn...)), chain: "pre_frag", noAcceptChain: "tcp_in"},
					)
				}
				for _, tc := range steps {
					run(t, policy, tc)
				}
			})

			t.Run("PolicyUpdateKeepsFlow", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				run(t, policy, svcStep{name: "OpenFlow_SYN", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, 42000, 22, tcpFlagSYN, 5, 0), chain: "tcp_track", accept: true})

				replacePolicy(t, ctx, m, ns, policy)
				run(t, policy, svcStep{name: "ReplyAfterSamePolicyReplace", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 42000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in", accept: true})

				policyNoOut := fixturePolicy()
				if ipv6 {
					policyNoOut.TCPOut6 = nil
				} else {
					policyNoOut.TCPOut4 = nil
				}
				replacePolicy(t, ctx, m, ns, policyNoOut)
				run(t, policyNoOut, svcStep{name: "ReplyAfterOutRuleRemoved", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 42000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in"})

				replacePolicy(t, ctx, m, ns, policy)
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				run(t, policy, svcStep{name: "ReplyAfterFlushLiveSets", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 42000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in"})
				run(t, policy, svcStep{name: "RecreateFlowWithACK", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, 42000, 22, tcpFlagACK, 5, 0), chain: "tcp_track", accept: true})
				run(t, policy, svcStep{name: "ReplyAfterACKRecreatesFlow", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 42000, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in", accept: true})
			})

			// ADR-204: a full set refuses new connections and keeps the existing ones.
			t.Run("FullFlowSets", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				const old, fresh uint16 = 43000, 43001
				run(t, policy, svcStep{name: "TCP_Open", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, old, 22, tcpFlagSYN, 5, 0), chain: "tcp_track", accept: true})
				run(t, policy, svcStep{name: "UDP_Open", ipv6: ipv6, egress: true, dst: 3, pkt: svcUDPPacket(ipv6, 1, 3, old, 5000, 8, 0), chain: "udp_track", accept: true})
				fillFlowSet(t, ctx, flowSet, selfAddr, peer3Addr)
				fillFlowSet(t, ctx, strings.Replace(flowSet, "tcp", "udp", 1), selfAddr, peer3Addr)

				for _, tc := range []svcStep{
					{name: "TCP_New", egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, fresh, 22, tcpFlagSYN, 5, 0), chain: "tcp_track"},
					{name: "TCP_New_Reply", pkt: svcTCPFrame(ipv6, 3, 1, 22, fresh, tcpFlagSYN|tcpFlagACK, 5, 0), chain: "tcp_in"},
					{name: "TCP_Old", egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, old, 22, tcpFlagACK, 5, 0), chain: "tcp_track", accept: true},
					{name: "TCP_Old_Reply", pkt: svcTCPFrame(ipv6, 3, 1, 22, old, tcpFlagACK, 5, 0), chain: "tcp_in", accept: true},
					{name: "UDP_New", egress: true, dst: 3, pkt: svcUDPPacket(ipv6, 1, 3, fresh, 5000, 8, 0), chain: "udp_track"},
					{name: "UDP_New_Reply", pkt: svcUDPFrame(ipv6, 3, 1, 5000, fresh, 8, 0), chain: "udp_in"},
					{name: "UDP_Old", egress: true, dst: 3, pkt: svcUDPPacket(ipv6, 1, 3, old, 5000, 8, 0), chain: "udp_track", accept: true},
					{name: "UDP_Old_Reply", pkt: svcUDPFrame(ipv6, 3, 1, 5000, old, 8, 0), chain: "udp_in", accept: true},
				} {
					tc.ipv6 = ipv6
					run(t, policy, tc)
				}
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
			})

			t.Run("ClosedFlowTimeout", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				const sport uint16 = 41000
				run(t, policy, svcStep{name: "SYN", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, sport, 22, tcpFlagSYN, 5, 0), chain: "tcp_track", accept: true})
				run(t, policy, svcStep{name: "ACK_BeforeFIN", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, sport, 22, tcpFlagACK, 5, 0), chain: "tcp_track", accept: true})
				if exp := readFlowExpires(t, ns, flowSet, selfAddr, sport, peer3Addr, 22); exp <= 7000 {
					t.Fatalf("case ClosedFlowTimeout/%s/ACK_BeforeFIN: %s expires=%d, want > 7000", family, flowSet, exp)
				}

				run(t, policy, svcStep{name: "FIN", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, sport, 22, tcpFlagFIN, 5, 0), chain: "tcp_track", accept: true})
				if exp := readFlowExpires(t, ns, flowSet, selfAddr, sport, peer3Addr, 22); exp > ShortFlowTimeoutSeconds {
					t.Fatalf("case ClosedFlowTimeout/%s/FIN: %s expires=%d, want <= %d", family, flowSet, exp, ShortFlowTimeoutSeconds)
				}

				run(t, policy, svcStep{name: "ACK_AfterFIN", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, sport, 22, tcpFlagACK, 5, 0), chain: "tcp_track", accept: true})
				if exp := readFlowExpires(t, ns, flowSet, selfAddr, sport, peer3Addr, 22); exp > ShortFlowTimeoutSeconds {
					t.Fatalf("case ClosedFlowTimeout/%s/ACK_AfterFIN: %s expires=%d, want <= %d", family, flowSet, exp, ShortFlowTimeoutSeconds)
				}

				run(t, policy, svcStep{name: "Reopen_SYN", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, sport, 22, tcpFlagSYN, 5, 0), chain: "tcp_track", accept: true})
				run(t, policy, svcStep{name: "Reopen_ACK", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, sport, 22, tcpFlagACK, 5, 0), chain: "tcp_track", accept: true})
				if exp := readFlowExpires(t, ns, flowSet, selfAddr, sport, peer3Addr, 22); exp <= 7000 {
					t.Fatalf("case ClosedFlowTimeout/%s/Reopen_ACK: %s expires=%d, want > 7000", family, flowSet, exp)
				}
			})

			t.Run("ClosedGate", func(t *testing.T) {
				resetLiveSets(t, ctx, m, ns, 60*time.Second)
				run(t, policy, svcStep{name: "OpenFlow_SYN", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, 43000, 22, tcpFlagSYN, 5, 0), chain: "tcp_track", accept: true})
				packetIdentity(t, ns)
				if err := m.CloseGate(ctx); err != nil {
					t.Fatalf("case ClosedGate/%s: close gate: %v", family, err)
				}
				// The next address family needs an open gate again.
				defer resetLiveSets(t, ctx, m, ns, 60*time.Second)
				steps := []svcStep{
					{name: "AllowedSYN_Blocked", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 2, 1, 50040, 443, tcpFlagSYN, 5, 0), gateClosed: true, chain: "gate", noAcceptChain: "tcp_in"},
					{name: "FlowReply_Blocked", ipv6: ipv6, pkt: svcTCPFrame(ipv6, 3, 1, 22, 43000, tcpFlagSYN|tcpFlagACK, 5, 0), gateClosed: true, chain: "gate", noAcceptChain: "tcp_in"},
					{name: "EgressSYN_Blocked", ipv6: ipv6, egress: true, dst: 3, pkt: svcTCPPacket(ipv6, 1, 3, 43001, 22, tcpFlagSYN, 5, 0), gateClosed: true, chain: "gate", noAcceptChain: "tcp_track"},
				}
				for _, tc := range steps {
					run(t, policy, tc)
				}
			})
		})
	}
}

// fillFlowSet adds entries until the set holds its maximum, counting the one
// that the caller already opened. Their remote port 9 matches no test packet.
func fillFlowSet(t *testing.T, ctx context.Context, set, self, peer string) {
	t.Helper()
	var script strings.Builder
	fmt.Fprintf(&script, "add element inet %s %s { ", svcPacketTable, set)
	for i := 1; i < FlowSetMaxEntries; i++ {
		fmt.Fprintf(&script, "%s . %d . %s . 9, ", self, i, peer)
	}
	script.WriteString("}\n")
	// #nosec G204 -- fixed names inside the owned zhlab- namespace.
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fill %s: %v: %.200s", set, err, out)
	}
}

func runSvcStep(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy, peer string, v4Sock, v6Sock int, tc svcStep) {
	t.Helper()
	gateIF := svcAgentIF
	if tc.gateClosed {
		gateIF = ""
	}
	before := waitStableChain(t, ctx, m, policy, gateIF, tc.chain)
	if tc.egress {
		if tc.ipv6 {
			sendEgressV6(t, v6Sock, tc.dst, tc.pkt, !tc.accept)
		} else {
			sendEgressV4(t, v4Sock, tc.dst, tc.pkt, !tc.accept)
		}
	} else {
		svcPacketTransmit(t, peer, tc.pkt)
	}
	after := waitSvcCounter(t, ctx, m, policy, gateIF, tc, before)
	if tc.noAcceptChain != "" && after.Diagnostics.ChainAccepts[tc.noAcceptChain] != before.Diagnostics.ChainAccepts[tc.noAcceptChain] {
		t.Fatalf("case %s: chain %s accept counter rose from %d to %d",
			tc.name, tc.noAcceptChain, before.Diagnostics.ChainAccepts[tc.noAcceptChain], after.Diagnostics.ChainAccepts[tc.noAcceptChain])
	}
}

// waitSvcCounter returns once the one packet of a step was counted where the
// step expects it.
func waitSvcCounter(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy, gateIF string, tc svcStep, before *TableSnapshot) *TableSnapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		cur := mustReadGateSnapshot(t, ctx, m, policy, gateIF)
		got, want := cur.Diagnostics.ChainDrops[tc.chain], before.Diagnostics.ChainDrops[tc.chain]+1
		if tc.accept {
			got, want = cur.Diagnostics.ChainAccepts[tc.chain], before.Diagnostics.ChainAccepts[tc.chain]+1
		}
		if got == want {
			return cur
		}
		if got > want || time.Now().After(deadline) {
			t.Fatalf("case %s: chain %s counted %d, want %d (accept=%v)", tc.name, tc.chain, got, want, tc.accept)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func replacePolicy(t *testing.T, ctx context.Context, m *NFTManager, ns string, policy admission.FilterPolicy) {
	t.Helper()
	packetIdentity(t, ns)
	if err := m.CloseGate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.ReplaceSets(ctx, policy); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenGate(ctx, 60*time.Second); err != nil {
		t.Fatal(err)
	}
}

// waitStableChain lets auto-generated kernel replies (e.g. RST+ACK) settle on
// the target chain before taking the baseline for the next single-packet step.
func waitStableChain(t *testing.T, ctx context.Context, m *NFTManager, policy admission.FilterPolicy, gateIF, chain string) *TableSnapshot {
	t.Helper()
	prev := mustReadGateSnapshot(t, ctx, m, policy, gateIF)
	deadline := time.NewTimer(500 * time.Millisecond)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-deadline.C:
			return prev
		case <-tick.C:
		}
		cur := mustReadGateSnapshot(t, ctx, m, policy, gateIF)
		if cur.Diagnostics.ChainAccepts[chain] == prev.Diagnostics.ChainAccepts[chain] &&
			cur.Diagnostics.ChainDrops[chain] == prev.Diagnostics.ChainDrops[chain] {
			return cur
		}
		prev = cur
	}
}

func readFlowExpires(t *testing.T, ns, setName, srcAddr string, sport uint16, dstAddr string, dport uint16) int64 {
	t.Helper()
	packetIdentity(t, ns)
	raw := packetCommand(t, "nft", "-j", "list", "set", "inet", svcPacketTable, setName)
	var listing struct {
		NFTables []struct {
			Set *struct {
				Name string `json:"name"`
				Elem []struct {
					Elem struct {
						Val struct {
							Concat []json.RawMessage `json:"concat"`
						} `json:"val"`
						Expires *int64 `json:"expires"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &listing); err != nil {
		t.Fatalf("parse %s json: %v", setName, err)
	}
	for _, obj := range listing.NFTables {
		if obj.Set == nil || obj.Set.Name != setName {
			continue
		}
		for _, entry := range obj.Set.Elem {
			concat := entry.Elem.Val.Concat
			if len(concat) != 4 {
				continue
			}
			var s, d string
			var sp, dp uint16
			if err := json.Unmarshal(concat[0], &s); err != nil {
				continue
			}
			if err := json.Unmarshal(concat[1], &sp); err != nil {
				continue
			}
			if err := json.Unmarshal(concat[2], &d); err != nil {
				continue
			}
			if err := json.Unmarshal(concat[3], &dp); err != nil {
				continue
			}
			if s == srcAddr && sp == sport && d == dstAddr && dp == dport {
				if entry.Elem.Expires == nil {
					t.Fatalf("set %s flow %s:%d->%s:%d missing expires field", setName, srcAddr, sport, dstAddr, dport)
				}
				return *entry.Elem.Expires
			}
		}
	}
	t.Fatalf("set %s missing flow %s:%d->%s:%d", setName, srcAddr, sport, dstAddr, dport)
	return 0
}

func svcPacketTransmit(t *testing.T, peer string, frame []byte) {
	t.Helper()
	if !strings.HasPrefix(peer, "zhlab-pktsvc-") {
		t.Fatal("refusing injector outside owned service namespace")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// #nosec G204 -- P1-09 test-only frame injection inside owned zhlab- namespace.
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", peer, executable,
		"-test.run=^TestAB03_AB11_NFTServicePackets$", "-test.timeout=2s")
	cmd.Env = append(os.Environ(), svcPacketChildEnv+"="+peer, svcPacketFrameEnv+"="+hex.EncodeToString(frame))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("inject service frame: %v: %s", err, out)
	}
}

func svcTCPPacket(ipv6 bool, src, dst byte, sport, dport uint16, flags, doff byte, cutLen int) []byte {
	seg := buildTCPSegment(ipv6, src, dst, sport, dport, flags, doff, cutLen)
	if ipv6 {
		return buildIPv6Packet(src, dst, 6, seg)
	}
	return buildIPv4Packet(src, dst, 0, 6, seg)
}

func svcTCPFrame(ipv6 bool, src, dst byte, sport, dport uint16, flags, doff byte, cutLen int) []byte {
	seg := buildTCPSegment(ipv6, src, dst, sport, dport, flags, doff, cutLen)
	if ipv6 {
		return buildEthernetV6(src, dst, 6, seg)
	}
	return buildEthernetV4(src, dst, 0, 6, seg)
}

func svcUDPPacket(ipv6 bool, src, dst byte, sport, dport, lengthField uint16, cutLen int) []byte {
	dg := buildUDPDatagram(ipv6, src, dst, sport, dport, lengthField, cutLen)
	if ipv6 {
		return buildIPv6Packet(src, dst, 17, dg)
	}
	return buildIPv4Packet(src, dst, 0, 17, dg)
}

func svcUDPFrame(ipv6 bool, src, dst byte, sport, dport, lengthField uint16, cutLen int) []byte {
	dg := buildUDPDatagram(ipv6, src, dst, sport, dport, lengthField, cutLen)
	if ipv6 {
		return buildEthernetV6(src, dst, 17, dg)
	}
	return buildEthernetV4(src, dst, 0, 17, dg)
}

func buildTCPSegment(ipv6 bool, src, dst byte, sport, dport uint16, flags, doff byte, cutLen int) []byte {
	hdrLen := 20
	if int(doff)*4 > hdrLen {
		hdrLen = int(doff) * 4
	}
	seg := make([]byte, hdrLen)
	binary.BigEndian.PutUint16(seg[0:2], sport)
	binary.BigEndian.PutUint16(seg[2:4], dport)
	binary.BigEndian.PutUint32(seg[4:8], 0x1000)
	if flags&tcpFlagACK != 0 {
		binary.BigEndian.PutUint32(seg[8:12], 0x2000)
	}
	seg[12] = doff << 4
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:16], 4096)
	binary.BigEndian.PutUint16(seg[16:18], transportChecksum(ipv6, src, dst, 6, seg))
	if cutLen > 0 && cutLen < len(seg) {
		seg = seg[:cutLen]
		if len(seg) >= 18 {
			seg[16], seg[17] = 0, 0
			binary.BigEndian.PutUint16(seg[16:18], transportChecksum(ipv6, src, dst, 6, seg))
		}
	}
	return seg
}

func buildUDPDatagram(ipv6 bool, src, dst byte, sport, dport, lengthField uint16, cutLen int) []byte {
	dg := make([]byte, 8)
	binary.BigEndian.PutUint16(dg[0:2], sport)
	binary.BigEndian.PutUint16(dg[2:4], dport)
	if lengthField == 0 {
		lengthField = 8
	}
	binary.BigEndian.PutUint16(dg[4:6], lengthField)
	binary.BigEndian.PutUint16(dg[6:8], transportChecksum(ipv6, src, dst, 17, dg))
	if cutLen > 0 && cutLen < len(dg) {
		dg = dg[:cutLen]
	}
	return dg
}

func transportChecksum(ipv6 bool, srcByte, dstByte, proto byte, payload []byte) uint16 {
	var pseudo []byte
	if ipv6 {
		src := netip.MustParseAddr("fd00:db8::").As16()
		dst := netip.MustParseAddr("fd00:db8::").As16()
		src[15], dst[15] = srcByte, dstByte
		pseudo = make([]byte, 40+len(payload))
		copy(pseudo[0:16], src[:])
		copy(pseudo[16:32], dst[:])
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(payload))) // #nosec G115 -- fixed small synthetic packet.
		pseudo[39] = proto
		copy(pseudo[40:], payload)
	} else {
		pseudo = make([]byte, 12+len(payload))
		copy(pseudo[0:4], []byte{100, 64, 0, srcByte})
		copy(pseudo[4:8], []byte{100, 64, 0, dstByte})
		pseudo[9] = proto
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(payload))) // #nosec G115 -- fixed small synthetic packet.
		copy(pseudo[12:], payload)
	}
	sum := packetChecksum(pseudo)
	if proto == 17 && sum == 0 {
		return 0xffff
	}
	return sum
}

func buildIPv4OptionsPacket(src, dst, proto byte, payload []byte) []byte {
	hdr := make([]byte, 24)
	hdr[0] = 0x46                                                       // IHL 6: 20-byte base header plus 4 NOP option bytes.
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(hdr)+len(payload))) // #nosec G115 -- fixed small synthetic packet.
	hdr[4], hdr[5] = 0x12, 0x34
	hdr[8] = 64
	hdr[9] = proto
	copy(hdr[12:16], []byte{100, 64, 0, src})
	copy(hdr[16:20], []byte{100, 64, 0, dst})
	hdr[20], hdr[21], hdr[22], hdr[23] = 1, 1, 1, 1
	binary.BigEndian.PutUint16(hdr[10:12], packetChecksum(hdr))
	return append(hdr, payload...)
}

func buildEthernetIPv4Options(src, dst, proto byte, payload []byte) []byte {
	ether := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00}
	return append(ether, buildIPv4OptionsPacket(src, dst, proto, payload)...)
}
