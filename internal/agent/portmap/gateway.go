package portmap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

const (
	maxRouteTable = 64 << 10
	flagUp        = 0x1
	flagGateway   = 0x2
)

// parseDefaultRoute returns the interface and the gateway of the IPv4 default
// route with the lowest metric in the format of /proc/net/route. Routes of the
// overlay interface never lead to a router.
func parseDefaultRoute(table []byte, overlay string) (string, netip.Addr, bool) {
	if len(table) > maxRouteTable {
		return "", netip.Addr{}, false
	}
	var name string
	var gateway netip.Addr
	var best uint64
	for line := range bytes.Lines(table) {
		f := strings.Fields(string(line))
		if len(f) < 8 || f[0] == overlay || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		gw, err1 := strconv.ParseUint(f[2], 16, 32)
		flags, err2 := strconv.ParseUint(f[3], 16, 16)
		metric, err3 := strconv.ParseUint(f[6], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil || flags&(flagUp|flagGateway) != flagUp|flagGateway || gw == 0 {
			continue
		}
		if name != "" && metric >= best {
			continue
		}
		// The kernel prints the network-order bytes as one host-order number.
		var raw [4]byte
		binary.NativeEndian.PutUint32(raw[:], uint32(gw)) // #nosec G115 -- parsed with 32 bits
		name, gateway, best = f[0], netip.AddrFrom4(raw), metric
	}
	return name, gateway, name != ""
}
