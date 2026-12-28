//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/agent/filter"
	"golang.org/x/sys/unix"
)

const maxObserveDrainPackets = 4096

type nftStatusReport struct {
	Table          string   `json:"table"`
	Interface      string   `json:"interface"`
	GateOpen       []string `json:"gate_open"`
	Live4Count     int      `json:"live4"`
	Live6Count     int      `json:"live6"`
	PreFragDrops   uint64   `json:"pre_frag_drops"`
	OutFragDrops   uint64   `json:"out_frag_drops"`
	InFilterDrops  uint64   `json:"in_filter_drops"`
	FwdFilterDrops uint64   `json:"fwd_filter_drops"`
	OutFilterDrops uint64   `json:"out_filter_drops"`
	GateDrops      uint64   `json:"gate_drops"`
	EchoInDrops    uint64   `json:"echo_in_drops"`
	EchoInAccepts  uint64   `json:"echo_in_accepts"`
	EchoOutDrops   uint64   `json:"echo_out_drops"`
	EchoOutAccepts uint64   `json:"echo_out_accepts"`
	TCPInDrops     uint64   `json:"tcp_in_drops"`
	TCPInAccepts   uint64   `json:"tcp_in_accepts"`
	UDPInDrops     uint64   `json:"udp_in_drops"`
	UDPInAccepts   uint64   `json:"udp_in_accepts"`
}

func validateLabInterface(ifname string) error {
	if !strings.HasPrefix(ifname, "zhlab-") {
		return fmt.Errorf("refusing interface outside zhlab- scope: %q", ifname)
	}
	return filter.ValidateInterfaceName(ifname)
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}

func sendTun(ctx context.Context, ifname string, pkt []byte, count int) error {
	if err := validateLabInterface(ifname); err != nil {
		return err
	}
	if len(pkt) < ipv4HeaderLen || len(pkt) > maxOverlayPacketBytes {
		return errors.New("invalid L3 packet size for TUN injection")
	}
	if count < 1 || count > 1000 {
		return errors.New("count must be in [1, 1000]")
	}
	var ethProto uint16
	switch pkt[0] >> 4 {
	case 4:
		ethProto = unix.ETH_P_IP
	case 6:
		ethProto = unix.ETH_P_IPV6
	default:
		return errors.New("packet must start with IPv4 or IPv6 header")
	}
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return fmt.Errorf("lookup interface %s: %w", ifname, err)
	}
	netProto := htons(ethProto)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(netProto))
	if err != nil {
		return fmt.Errorf("open AF_PACKET raw socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()

	sa := &unix.SockaddrLinklayer{
		Ifindex:  iface.Index,
		Protocol: netProto,
	}
	for i := 0; i < count; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := unix.Sendto(fd, pkt, 0, sa); err != nil {
			return fmt.Errorf("send TUN packet on %s: %w", ifname, err)
		}
	}
	return nil
}

func sendEgress(ctx context.Context, ifname string, dst netip.Addr, pkt []byte, expectDrop bool) error {
	if err := validateLabInterface(ifname); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var (
		fd int
		sa unix.Sockaddr
	)
	if dst.Is4() {
		var err error
		fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
		if err != nil {
			return fmt.Errorf("open raw IPv4 egress socket: %w", err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("setsockopt IP_HDRINCL: %w", err)
		}
		sa = &unix.SockaddrInet4{Addr: dst.As4()}
	} else {
		var err error
		fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
		if err != nil {
			return fmt.Errorf("open raw IPv6 egress socket: %w", err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("setsockopt IPV6_HDRINCL: %w", err)
		}
		sa = &unix.SockaddrInet6{Addr: dst.As16()}
	}
	defer func() { _ = unix.Close(fd) }()

	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname); err != nil {
		return fmt.Errorf("SO_BINDTODEVICE %s: %w", ifname, err)
	}
	err := unix.Sendto(fd, pkt, 0, sa)
	if expectDrop {
		if err != nil && !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("egress send expected drop/EPERM, got: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("egress send on %s: %w", ifname, err)
	}
	return nil
}

func openPacketObserver(ifname string, protocol uint16) (int, error) {
	if err := validateLabInterface(ifname); err != nil {
		return -1, err
	}
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return -1, fmt.Errorf("lookup interface %s: %w", ifname, err)
	}
	netProto := htons(protocol)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(netProto))
	if err != nil {
		return -1, fmt.Errorf("open observer AF_PACKET on %s: %w", ifname, err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: netProto, Ifindex: iface.Index}); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("bind observer on %s: %w", ifname, err)
	}
	return fd, nil
}

func observePackets(
	ctx context.Context,
	underlayIF, overlayIF string,
	wgPort uint16,
	spoofSrcs []netip.Addr,
	readyFile, stopFile, outPath string,
	duration time.Duration,
	out io.Writer,
) error {
	if duration <= 0 || duration > time.Minute {
		return errors.New("duration must be in (0, 1m]")
	}
	underlayFD, err := openPacketObserver(underlayIF, unix.ETH_P_IP)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(underlayFD) }()

	overlayFD, err := openPacketObserver(overlayIF, unix.ETH_P_ALL)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(overlayFD) }()

	spoofSet := make(map[netip.Addr]struct{}, len(spoofSrcs))
	for _, a := range spoofSrcs {
		spoofSet[a] = struct{}{}
	}

	if readyFile != "" {
		// #nosec G304 -- lab harness writes run-scoped readiness sentinel.
		if err := os.WriteFile(filepath.Clean(readyFile), []byte("ready\n"), 0o600); err != nil {
			return fmt.Errorf("write ready file: %w", err)
		}
	}

	var report observeReport
	buf := make([]byte, maxObserveFrameBytes)
	deadline := time.Now().Add(duration)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	drain := func() error {
		if err := drainUnderlay(underlayFD, buf, wgPort, &report); err != nil {
			return err
		}
		return drainOverlay(overlayFD, buf, spoofSet, &report)
	}

	for {
		if err := drain(); err != nil {
			return err
		}
		if stopFile != "" {
			if _, err := os.Stat(filepath.Clean(stopFile)); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			_ = drain()
			return writeObserveReport(outPath, out, report)
		case <-ticker.C:
		}
	}
	if err := drain(); err != nil {
		return err
	}
	return writeObserveReport(outPath, out, report)
}

func drainUnderlay(fd int, buf []byte, wgPort uint16, report *observeReport) error {
	for range maxObserveDrainPackets {
		n, from, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("recv underlay: %w", err)
		}
		addr, ok := from.(*unix.SockaddrLinklayer)
		if !ok || addr.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		observeUnderlayPacket(buf[:n], wgPort, report)
	}
	return nil
}

func drainOverlay(fd int, buf []byte, spoofSet map[netip.Addr]struct{}, report *observeReport) error {
	for range maxObserveDrainPackets {
		n, from, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("recv overlay: %w", err)
		}
		addr, ok := from.(*unix.SockaddrLinklayer)
		if !ok || addr.Pkttype == unix.PACKET_OUTGOING || n < 1 {
			continue
		}
		observeOverlayPacket(buf[:n], spoofSet, report)
	}
	return nil
}

func writeObserveReport(outPath string, out io.Writer, report observeReport) error {
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if outPath != "" {
		// #nosec G304 -- lab harness writes run-scoped artifact report.
		return os.WriteFile(filepath.Clean(outPath), data, 0o600)
	}
	_, err = out.Write(data)
	return err
}

func readNFTStatus(ctx context.Context, ifname, tableName string, out io.Writer) error {
	if err := validateLabInterface(ifname); err != nil {
		return err
	}
	if err := filter.ValidateTableName(tableName); err != nil {
		return err
	}
	nftCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// #nosec G204 -- validated nftables table identifier inside zhlab- namespace.
	cmd := exec.CommandContext(nftCtx, "nft", "-j", "list", "table", "inet", tableName)
	raw, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("nft list table inet %s: %w", tableName, err)
	}
	snap, err := filter.ParseAndVerifyTableJSON(raw, tableName, ifname)
	if err != nil {
		return fmt.Errorf("verify nft table inet %s: %w", tableName, err)
	}
	gateOpen := append([]string(nil), snap.GateOpen...)
	if gateOpen == nil {
		gateOpen = []string{}
	}
	// A packet that no rule allows ends in a chain below the hook (ADR-214).
	drops := func(chains ...string) (n uint64) {
		for _, chain := range chains {
			n += snap.Diagnostics.ChainDrops[chain]
		}
		return n
	}
	report := nftStatusReport{
		Table:          snap.TableName,
		Interface:      ifname,
		GateOpen:       gateOpen,
		Live4Count:     snap.Live4Count,
		Live6Count:     snap.Live6Count,
		PreFragDrops:   snap.Diagnostics.ChainDrops["pre_frag"],
		OutFragDrops:   snap.Diagnostics.ChainDrops["out_frag"],
		InFilterDrops:  drops("in_filter", "route_in", "route_reply"),
		FwdFilterDrops: drops("fwd_in", "fwd_serve", "route_serve", "fwd_out", "fwd_answer", "route_answer"),
		OutFilterDrops: drops("out_filter", "route_out", "route_open"),
		GateDrops:      snap.Diagnostics.ChainDrops["gate"],
		EchoInDrops:    snap.Diagnostics.ChainDrops["echo_in"],
		EchoInAccepts:  snap.Diagnostics.ChainAccepts["echo_in"],
		EchoOutDrops:   snap.Diagnostics.ChainDrops["echo_out"],
		EchoOutAccepts: snap.Diagnostics.ChainAccepts["echo_out"],
		TCPInDrops:     snap.Diagnostics.ChainDrops["tcp_in"],
		TCPInAccepts:   snap.Diagnostics.ChainAccepts["tcp_in"],
		UDPInDrops:     snap.Diagnostics.ChainDrops["udp_in"],
		UDPInAccepts:   snap.Diagnostics.ChainAccepts["udp_in"],
	}
	return json.NewEncoder(out).Encode(report)
}
