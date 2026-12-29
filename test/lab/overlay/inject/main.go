// Command labinject injects synthetic L3/TUN/egress packets, inspects verified
// agent nftables counters, and serves S4(e) fault-injection control streams
// inside zhlab- namespaces (P1-13 S4).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/agent/filter"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "labinject:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, diag io.Writer) (err error) {
	// AB-21: rejected packet inputs and dependency errors stay out of evidence.
	defer func() {
		if err != nil {
			err = errors.New("injection lab operation failed")
		}
	}()
	fs := flag.NewFlagSet("labinject", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	mode := fs.String("mode", "", "send-tun, send-egress, observe, nft-status, fault-controller, init-db, publish-policy, subnet-route, or exit-route")
	ifname := fs.String("ifname", "", "zhlab- interface name")
	table := fs.String("table", filter.DefaultTableName, "nftables inet table name")
	srcStr := fs.String("src", "", "source IPv4/IPv6 address")
	dstStr := fs.String("dst", "", "destination IPv4/IPv6 address")
	kindStr := fs.String("kind", "", "synthetic packet kind")
	idVal := fs.Uint("id", 0xbeef, "ICMP echo identifier (0..65535)")
	seqVal := fs.Uint("seq", 1, "ICMP echo sequence (0..65535)")
	quoteIDVal := fs.Uint("quote-id", 0, "quoted ICMP echo identifier (0..65535)")
	quoteSeqVal := fs.Uint("quote-seq", 0, "quoted ICMP echo sequence (0..65535)")
	sportVal := fs.Uint("sport", 23456, "TCP/UDP source port (1..65535)")
	dportVal := fs.Uint("dport", 23457, "TCP/UDP destination port (1..65535)")
	count := fs.Int("count", 1, "packet transmit count (1..1000)")
	expectDrop := fs.Bool("expect-drop", false, "for send-egress: expect nftables drop/EPERM")

	underlayIF := fs.String("underlay-if", "", "zhlab- underlay interface to observe")
	overlayIF := fs.String("overlay-if", "", "zhlab- overlay TUN interface to observe")
	wgPort := fs.Uint("wg-port", 51820, "WireGuard UDP port to observe")
	spoofSrcsCSV := fs.String("spoof-srcs", "", "comma-separated spoofed source IPs to detect")
	readyFile := fs.String("ready-file", "", "readiness sentinel file path")
	stopFile := fs.String("stop-file", "", "stop sentinel file path")
	outPath := fs.String("out", "", "optional output file path")
	duration := fs.Duration("duration", 10*time.Second, "observation duration (0, 1m]")

	listenAddr := fs.String("listen", "", "fault-controller listen ip:port")
	controllerID := fs.String("controller-id", "", "fault-controller ID")
	dbPath := fs.String("db", "", "fault-controller SQLite DB path")
	networkID := fs.String("network", "", "network ID for publish-policy and subnet-route")
	routeAction := fs.String("action", "", "list, approve, or revoke for subnet-route")
	routeNode := fs.String("node", "", "node ID for subnet-route")
	routePrefix := fs.String("prefix", "", "prefix for subnet-route")
	policyPath := fs.String("policy-file", "", "policy document for publish-policy")
	pepperPath := fs.String("pepper-file", "", "fault-controller 32-byte pepper file")
	tlsCert := fs.String("tls-cert", "", "fault-controller TLS certificate PEM path")
	tlsKey := fs.String("tls-key", "", "fault-controller TLS private key PEM path")
	triggerFile := fs.String("trigger-file", "", "trigger file causing fault-controller to emit fault delta")
	doneFile := fs.String("done-file", "", "marker file written after fault delta is queued")
	faultMode := fs.String("fault-mode", string(FaultSameRevConflict), "same-rev-conflict, rev-regression, or valid-delta")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	switch *mode {
	case "send-tun", "send-egress":
		spec, err := parsePacketSpec(*srcStr, *dstStr, *kindStr, *idVal, *seqVal, *quoteIDVal, *quoteSeqVal, *sportVal, *dportVal)
		if err != nil {
			return err
		}
		pkt, err := BuildPacket(spec)
		if err != nil {
			return err
		}
		if *mode == "send-tun" {
			return sendTun(ctx, *ifname, pkt, *count)
		}
		return sendEgress(ctx, *ifname, spec.Dst, pkt, *expectDrop)

	case "observe":
		if *wgPort == 0 || *wgPort > 65535 {
			return errors.New("invalid wg-port")
		}
		spoofSrcs, err := parseAddrList(*spoofSrcsCSV)
		if err != nil {
			return err
		}
		return observePackets(
			ctx, *underlayIF, *overlayIF,
			uint16(*wgPort), // #nosec G115 -- port validated in [1, 65535].
			spoofSrcs, *readyFile, *stopFile, *outPath, *duration, out,
		)

	case "nft-status":
		return readNFTStatus(ctx, *ifname, *table, out)

	case "init-db":
		// The product refuses admin commands on an uninitialized database
		// (ErrSchemaUninitialized); only the daemon or this helper may create it.
		return initDB(ctx, *dbPath)

	case "publish-policy":
		return publishPolicy(ctx, *dbPath, *networkID, *policyPath)

	case "subnet-route", "exit-route":
		return subnetRoute(ctx, *mode == "exit-route", *dbPath, *networkID, *routeAction, *routeNode, *routePrefix, out)

	case "fault-controller":
		return runFaultController(ctx, FaultControllerConfig{
			ListenAddr:   *listenAddr,
			ControllerID: *controllerID,
			DBPath:       *dbPath,
			PepperPath:   *pepperPath,
			TLSCertPath:  *tlsCert,
			TLSKeyPath:   *tlsKey,
			TriggerFile:  *triggerFile,
			ReadyFile:    *readyFile,
			DoneFile:     *doneFile,
			FaultMode:    FaultMode(*faultMode),
		})

	default:
		return errors.New("invalid -mode")
	}
}

func parsePacketSpec(srcStr, dstStr, kindStr string, idVal, seqVal, quoteIDVal, quoteSeqVal, sportVal, dportVal uint) (PacketSpec, error) {
	src, err := netip.ParseAddr(strings.TrimSpace(srcStr))
	if err != nil {
		return PacketSpec{}, fmt.Errorf("invalid -src: %w", err)
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(dstStr))
	if err != nil {
		return PacketSpec{}, fmt.Errorf("invalid -dst: %w", err)
	}
	kind, err := ParsePacketKind(kindStr)
	if err != nil {
		return PacketSpec{}, err
	}
	if idVal > 65535 || seqVal > 65535 || quoteIDVal > 65535 || quoteSeqVal > 65535 {
		return PacketSpec{}, errors.New("ICMP id/seq out of uint16 bounds")
	}
	if sportVal == 0 || sportVal > 65535 || dportVal == 0 || dportVal > 65535 {
		return PacketSpec{}, errors.New("TCP/UDP port out of [1, 65535] bounds")
	}
	return PacketSpec{
		Src:      src,
		Dst:      dst,
		Kind:     kind,
		ID:       uint16(idVal),       // #nosec G115 -- range validated above.
		Seq:      uint16(seqVal),      // #nosec G115 -- range validated above.
		QuoteID:  uint16(quoteIDVal),  // #nosec G115 -- range validated above.
		QuoteSeq: uint16(quoteSeqVal), // #nosec G115 -- range validated above.
		SrcPort:  uint16(sportVal),    // #nosec G115 -- range validated above.
		DstPort:  uint16(dportVal),    // #nosec G115 -- range validated above.
	}, nil
}

// P1-13, AB-04: 4 KiB is an initial value allowing 32 IPv6 addresses plus spacing.
const maxAddrListBytes = 4096

func parseAddrList(csv string) ([]netip.Addr, error) {
	if len(csv) > maxAddrListBytes {
		return nil, errors.New("spoof-srcs byte limit exceeded")
	}
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	parts := strings.Split(csv, ",")
	if len(parts) > 32 {
		return nil, errors.New("too many spoof-srcs entries")
	}
	addrs := make([]netip.Addr, 0, len(parts))
	for _, raw := range parts {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !a.IsValid() || a.Is4In6() || a.Zone() != "" {
			return nil, fmt.Errorf("invalid address in -spoof-srcs: %q", raw)
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}
