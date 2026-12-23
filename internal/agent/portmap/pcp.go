package portmap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// PCP constants of RFC 6887.
const (
	pcpVersion   = 2
	pcpOpMap     = 1
	pcpAnswerBit = 0x80
	pcpUDP       = 17
	pcpHeader    = 24
	pcpMapLen    = pcpHeader + 36
	pcpMaxLen    = 1100

	pcpSuccess       = 0
	pcpUnsuppVersion = 1
	pcpUnsuppOpcode  = 4
	pcpUnsuppProto   = 9
)

var errPCPIgnored = errors.New("portmap: not an answer to this request")

type pcpClient struct{ port uint16 }

// NewPCP returns a PCP client (RFC 6887). Port 0 means 5351.
func NewPCP(port uint16) Client { return pcpClient{udpPort(port)} }

func (pcpClient) Protocol() Protocol { return ProtocolPCP }

func (c pcpClient) Map(ctx context.Context, r Request) (Mapping, error) {
	m, err := c.exchange(ctx, r, RequestedLease)
	if err != nil {
		return Mapping{}, err
	}
	m.Lease, err = clampLease(m.Lease)
	if err != nil {
		_ = c.Unmap(ctx, r)
		return Mapping{}, err
	}
	return m, nil
}

func (c pcpClient) Unmap(ctx context.Context, r Request) error {
	r.External = netip.AddrPort{}
	_, err := c.exchange(ctx, r, 0)
	return err
}

func (c pcpClient) exchange(ctx context.Context, r Request, lease time.Duration) (Mapping, error) {
	if !udpValidRequest(r) {
		return Mapping{}, ErrNotOffered
	}
	var m Mapping
	var result error
	err := udpExchange(ctx, r, c.port, pcpRequest(r, lease), pcpMaxLen, func(raw []byte) bool {
		m, result = pcpParseAnswer(raw, r, lease == 0)
		return !errors.Is(result, errPCPIgnored)
	})
	if err != nil {
		return Mapping{}, err
	}
	return m, result
}

func pcpRequest(r Request, lease time.Duration) []byte {
	b := make([]byte, pcpMapLen)
	b[0], b[1] = pcpVersion, pcpOpMap
	binary.BigEndian.PutUint32(b[4:], uint32(lease/time.Second)) // #nosec G115 -- 0 or RequestedLease
	source := r.Source.As16()
	copy(b[8:24], source[:])
	copy(b[24:36], r.Nonce[:])
	b[36] = pcpUDP
	binary.BigEndian.PutUint16(b[40:], r.Port)
	external := netip.IPv4Unspecified()
	if r.External.IsValid() {
		external = r.External.Addr()
		binary.BigEndian.PutUint16(b[42:], r.External.Port())
	} else if lease != 0 {
		binary.BigEndian.PutUint16(b[42:], r.Port)
	}
	suggested := external.As16()
	copy(b[44:60], suggested[:])
	return b
}

// pcpParseAnswer returns errPCPIgnored for anything that does not answer r.
func pcpParseAnswer(raw []byte, r Request, deleting bool) (Mapping, error) {
	if len(raw) < 4 {
		return Mapping{}, errPCPIgnored
	}
	if raw[0] == 0 && raw[1]&pcpAnswerBit != 0 {
		return Mapping{}, ErrNotOffered // a NAT-PMP router (RFC 6887 appendix A)
	}
	if len(raw) < pcpHeader || len(raw) > pcpMaxLen || len(raw)%4 != 0 || raw[0] != pcpVersion || raw[1]&pcpAnswerBit == 0 {
		return Mapping{}, errPCPIgnored
	}
	result := raw[3]
	if result == pcpUnsuppVersion {
		return Mapping{}, ErrNotOffered // may hold no request data
	}
	if raw[1] != pcpAnswerBit|pcpOpMap || len(raw) < pcpMapLen || [12]byte(raw[24:36]) != r.Nonce ||
		raw[36] != pcpUDP && result != pcpUnsuppProto || binary.BigEndian.Uint16(raw[40:]) != r.Port {
		return Mapping{}, errPCPIgnored
	}
	switch result {
	case pcpSuccess:
	case pcpUnsuppOpcode, pcpUnsuppProto:
		return Mapping{}, ErrNotOffered
	default:
		return Mapping{}, fmt.Errorf("%w: pcp result", ErrRefused)
	}
	if deleting {
		return Mapping{}, nil
	}
	addr := netip.AddrFrom16([16]byte(raw[44:60]))
	port := binary.BigEndian.Uint16(raw[42:])
	if !addr.Is4In6() || port == 0 {
		return Mapping{}, errPCPIgnored
	}
	return Mapping{
		External: netip.AddrPortFrom(addr.Unmap(), port),
		Lease:    time.Duration(binary.BigEndian.Uint32(raw[4:])) * time.Second,
	}, nil
}
