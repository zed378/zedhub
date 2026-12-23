package netmon

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
)

const (
	maxProcRouteBytes = 256 * 1024
	maxProcRouteLines = 4096

	rtfUp      uint32 = 0x0001
	rtfGateway uint32 = 0x0002
	rtfReject  uint32 = 0x0200
)

var errRouteTableTooLarge = errors.New("netmon: route table exceeds size limit")

// parseIPv4DefaultRoute selects the lowest-metric UP default route from
// /proc/net/route contents, breaking ties deterministically.
func parseIPv4DefaultRoute(data []byte) (defaultRoute, error) {
	if len(data) > maxProcRouteBytes {
		return defaultRoute{}, errRouteTableTooLarge
	}
	var (
		best       defaultRoute
		bestMetric uint64
		found      bool
	)
	rest := data
	for lineNo := 0; lineNo < maxProcRouteLines && len(rest) > 0; lineNo++ {
		line, next := nextLine(rest)
		rest = next
		if lineNo == 0 {
			continue // header
		}
		fields := bytes.Fields(line)
		if len(fields) < 8 {
			continue
		}
		dst, err := parseHexUint32(fields[1])
		if err != nil || dst != 0 {
			continue
		}
		mask, err := parseHexUint32(fields[7])
		if err != nil || mask != 0 {
			continue
		}
		flags, err := parseHexUint32(fields[3])
		if err != nil || flags&rtfUp == 0 {
			continue
		}
		metric, err := strconv.ParseUint(string(fields[6]), 10, 64)
		if err != nil {
			continue
		}
		var gw netip.Addr
		if flags&rtfGateway != 0 {
			gwVal, err := parseHexUint32(fields[2])
			if err != nil {
				continue
			}
			if gwVal != 0 {
				var b [4]byte
				binary.NativeEndian.PutUint32(b[:], gwVal)
				gw = netip.AddrFrom4(b)
			}
		}
		cand := defaultRoute{iface: string(fields[0]), gateway: gw}
		if !found || betterRoute(cand, metric, best, bestMetric) {
			best = cand
			bestMetric = metric
			found = true
		}
	}
	return best, nil
}

// parseIPv6DefaultRoute selects the lowest-metric UP default route from
// /proc/net/ipv6_route contents, breaking ties deterministically.
func parseIPv6DefaultRoute(data []byte) (defaultRoute, error) {
	if len(data) > maxProcRouteBytes {
		return defaultRoute{}, errRouteTableTooLarge
	}
	var (
		best       defaultRoute
		bestMetric uint64
		found      bool
	)
	rest := data
	for lineNo := 0; lineNo < maxProcRouteLines && len(rest) > 0; lineNo++ {
		line, next := nextLine(rest)
		rest = next
		fields := bytes.Fields(line)
		if len(fields) < 10 {
			continue
		}
		dst, ok := parseHexIPv6(fields[0])
		if !ok || !dst.IsUnspecified() {
			continue
		}
		dstPlen, err := parseHexUint32(fields[1])
		if err != nil || dstPlen != 0 {
			continue
		}
		srcPlen, err := parseHexUint32(fields[3])
		if err != nil || srcPlen != 0 {
			continue
		}
		flags, err := parseHexUint32(fields[8])
		if err != nil || flags&rtfUp == 0 || flags&rtfReject != 0 {
			continue
		}
		metric, err := parseHexUint32(fields[5])
		if err != nil {
			continue
		}
		var gw netip.Addr
		if flags&rtfGateway != 0 {
			nh, ok := parseHexIPv6(fields[4])
			if !ok {
				continue
			}
			if !nh.IsUnspecified() {
				gw = nh
			}
		}
		cand := defaultRoute{iface: string(fields[9]), gateway: gw}
		if !found || betterRoute(cand, uint64(metric), best, bestMetric) {
			best = cand
			bestMetric = uint64(metric)
			found = true
		}
	}
	return best, nil
}

func betterRoute(cand defaultRoute, candMetric uint64, best defaultRoute, bestMetric uint64) bool {
	if candMetric != bestMetric {
		return candMetric < bestMetric
	}
	if cand.iface != best.iface {
		return cand.iface < best.iface
	}
	return cand.gateway.Compare(best.gateway) < 0
}

func nextLine(data []byte) (line, rest []byte) {
	if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
		line = data[:idx]
		rest = data[idx+1:]
	} else {
		line = data
		rest = nil
	}
	line = bytes.TrimSuffix(line, []byte{'\r'})
	return line, rest
}

func parseHexUint32(b []byte) (uint32, error) {
	v, err := strconv.ParseUint(string(b), 16, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func parseHexIPv6(b []byte) (netip.Addr, bool) {
	if len(b) != 32 {
		return netip.Addr{}, false
	}
	var raw [16]byte
	if _, err := hex.Decode(raw[:], b); err != nil {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16(raw).Unmap(), true
}
