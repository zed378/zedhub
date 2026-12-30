//go:build windows || darwin

package wg

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/zed378/zedhub/internal/controlproto"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// errDevice hides the text of wireguard-go, which may quote key material (AB-21).
var errDevice = errors.New("wg: device operation failed")

// boundedBuffer never grows, so no copy of the private key stays behind.
type boundedBuffer struct{ data []byte }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > cap(b.data)-len(b.data) {
		return 0, errDevice
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// dumpDevice returns the state of the device as the UAPI socket of Linux would.
// The caller clears it.
func dumpDevice(dev *device.Device) ([]byte, error) {
	const end = "errno=0\n\n"
	b := boundedBuffer{data: make([]byte, 0, handshakeMaxBytes)}
	if err := dev.IpcGetOperation(&b); err != nil || len(b.data)+len(end) > cap(b.data) {
		clear(b.data)
		return nil, errDevice
	}
	return append(b.data, end...), nil
}

// readDevice returns the public state: the private key is dropped here.
func readDevice(dev *device.Device) (wgtypes.Device, error) {
	raw, err := dumpDevice(dev)
	if err != nil {
		return wgtypes.Device{}, err
	}
	defer clear(raw)
	return parseDeviceUAPI(raw)
}

func parseDeviceUAPI(raw []byte) (wgtypes.Device, error) {
	var out wgtypes.Device
	fail := func() (wgtypes.Device, error) { return wgtypes.Device{}, errDevice }
	if len(raw) > handshakeMaxBytes {
		return fail()
	}
	var peer *wgtypes.Peer
	for line := range bytes.Lines(raw) {
		field, value, ok := bytes.Cut(bytes.TrimSuffix(line, []byte{'\n'}), []byte{'='})
		if !ok {
			if len(field) == 0 {
				continue
			}
			return fail()
		}
		switch string(field) {
		case "private_key":
			var key wgtypes.Key
			ok := decodeKey(&key, value)
			out.PublicKey = key.PublicKey()
			clear(key[:])
			if !ok {
				return fail()
			}
		case "listen_port":
			port, err := strconv.ParseUint(string(value), 10, 16)
			if err != nil {
				return fail()
			}
			out.ListenPort = int(port)
		case "public_key":
			if len(out.Peers) >= controlproto.MaxPeersPerView {
				return fail()
			}
			out.Peers = append(out.Peers, wgtypes.Peer{})
			peer = &out.Peers[len(out.Peers)-1]
			if !decodeKey(&peer.PublicKey, value) {
				return fail()
			}
		case "endpoint":
			ap, err := netip.ParseAddrPort(string(value))
			if err != nil || peer == nil {
				return fail()
			}
			peer.Endpoint = net.UDPAddrFromAddrPort(ap)
		case "allowed_ip":
			p, err := netip.ParsePrefix(string(value))
			if err != nil || peer == nil {
				return fail()
			}
			peer.AllowedIPs = append(peer.AllowedIPs, net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
		}
	}
	return out, nil
}

func decodeKey(key *wgtypes.Key, value []byte) bool {
	if len(value) != hex.EncodedLen(len(key)) {
		return false
	}
	_, err := hex.Decode(key[:], value)
	return err == nil
}

// configureDevice applies the fields that the agent uses and refuses the others.
func configureDevice(dev *device.Device, cfg wgtypes.Config) error {
	raw, err := encodeConfig(cfg)
	defer clear(raw)
	if err != nil {
		return err
	}
	if err := dev.IpcSetOperation(bytes.NewReader(raw)); err != nil {
		return errDevice
	}
	return nil
}

func encodeConfig(cfg wgtypes.Config) ([]byte, error) {
	if cfg.FirewallMark != nil {
		return nil, errDevice
	}
	var out []byte
	if cfg.PrivateKey != nil {
		// Growing this buffer would leave a copy of the key behind, so the peers
		// go into another one.
		peers, err := encodeConfig(wgtypes.Config{ListenPort: cfg.ListenPort, ReplacePeers: cfg.ReplacePeers, Peers: cfg.Peers})
		if err != nil {
			return nil, err
		}
		const name = "private_key="
		out = make([]byte, 0, len(name)+hex.EncodedLen(len(cfg.PrivateKey))+1+len(peers))
		out = hex.AppendEncode(append(out, name...), cfg.PrivateKey[:])
		return append(append(out, '\n'), peers...), nil
	}
	if cfg.ListenPort != nil {
		out = appendField(out, "listen_port", strconv.AppendInt(nil, int64(*cfg.ListenPort), 10))
	}
	if cfg.ReplacePeers {
		out = append(out, "replace_peers=true\n"...)
	}
	for _, p := range cfg.Peers {
		if p.PresharedKey != nil || p.PersistentKeepaliveInterval != nil {
			return nil, errDevice
		}
		out = appendField(out, "public_key", hex.AppendEncode(nil, p.PublicKey[:]))
		if p.Remove {
			out = append(out, "remove=true\n"...)
			continue
		}
		if p.UpdateOnly {
			out = append(out, "update_only=true\n"...)
		}
		if p.Endpoint != nil {
			ap := p.Endpoint.AddrPort()
			out = appendField(out, "endpoint", []byte(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()))
		}
		if p.ReplaceAllowedIPs {
			out = append(out, "replace_allowed_ips=true\n"...)
		}
		prefixes, err := ipNetsToPrefixes(p.AllowedIPs)
		if err != nil {
			return nil, errDevice
		}
		for _, prefix := range prefixes {
			out = appendField(out, "allowed_ip", []byte(prefix.String()))
		}
	}
	return out, nil
}

func appendField(out []byte, name string, value []byte) []byte {
	return append(append(append(append(out, name...), '='), value...), '\n')
}
