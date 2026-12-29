package pktfilter

import "golang.zx2c4.com/wireguard/tun"

// Device passes only the packets that the filter accepts, in both directions.
type Device struct {
	tun.Device
	filter *Filter
}

// Wrap puts the filter in front of a tunnel adapter (hard rule 5). WireGuard must
// get only the returned device.
func Wrap(inner tun.Device, f *Filter) *Device { return &Device{Device: inner, filter: f} }

// Read returns packets from this computer. A refused packet keeps its place with
// size zero, which wireguard-go skips.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.Device.Read(bufs, sizes, offset)
	for i := range n {
		if !d.filter.Outbound(bufs[i][offset : offset+sizes[i]]) {
			sizes[i] = 0
		}
	}
	return n, err
}

// Write delivers packets from peers. Refused packets count as written, because
// an error would make wireguard-go report a broken adapter.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	accepted := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if len(b) >= offset && d.filter.Inbound(b[offset:]) {
			accepted = append(accepted, b)
		}
	}
	if len(accepted) == 0 {
		return len(bufs), nil
	}
	if _, err := d.Device.Write(accepted, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}
