package portmap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// NAT-PMP constants of RFC 6886.
const (
	natpmpOpAddress  = 0
	natpmpOpMapUDP   = 1
	natpmpAnswerBit  = 0x80
	natpmpAddressLen = 12
	natpmpMapLen     = 16
	natpmpErrorLen   = 8

	natpmpUnsuppVersion = 1
	natpmpUnsuppOpcode  = 5
)

var errNATPMPIgnored = errors.New("portmap: not an answer to this request")

type natpmpClient struct{ port uint16 }

// NewNATPMP returns a NAT-PMP client (RFC 6886). Port 0 means 5351.
func NewNATPMP(port uint16) Client { return natpmpClient{udpPort(port)} }

func (natpmpClient) Protocol() Protocol { return ProtocolNATPMP }

func (c natpmpClient) Map(ctx context.Context, r Request) (Mapping, error) {
	if !udpValidRequest(r) {
		return Mapping{}, ErrNotOffered
	}
	var addr netip.Addr
	var result error
	err := udpExchange(ctx, r, c.port, []byte{0, natpmpOpAddress}, natpmpMapLen, func(raw []byte) bool {
		addr, result = natpmpParseAddress(raw)
		return !errors.Is(result, errNATPMPIgnored)
	})
	if err = errors.Join(err, result); err != nil {
		return Mapping{}, natpmpError(err)
	}
	port, lease, err := c.request(ctx, r, RequestedLease)
	if err != nil {
		return Mapping{}, err
	}
	if lease, err = clampLease(lease); err != nil {
		_ = c.Unmap(ctx, r)
		return Mapping{}, err
	}
	return Mapping{External: netip.AddrPortFrom(addr, port), Lease: lease}, nil
}

func (c natpmpClient) Unmap(ctx context.Context, r Request) error {
	if !udpValidRequest(r) {
		return ErrNotOffered
	}
	_, _, err := c.request(ctx, r, 0)
	return err
}

func (c natpmpClient) request(ctx context.Context, r Request, lease time.Duration) (uint16, time.Duration, error) {
	var port uint16
	var granted time.Duration
	var result error
	err := udpExchange(ctx, r, c.port, natpmpRequest(r, lease), natpmpMapLen, func(raw []byte) bool {
		port, granted, result = natpmpParseMap(raw, r.Port, lease == 0)
		return !errors.Is(result, errNATPMPIgnored)
	})
	if err = errors.Join(err, result); err != nil {
		return 0, 0, natpmpError(err)
	}
	return port, granted, nil
}

// natpmpError drops an ignored answer that came before the end of the exchange.
func natpmpError(err error) error {
	for _, e := range []error{context.Canceled, context.DeadlineExceeded, ErrRefused} {
		if errors.Is(err, e) {
			return e
		}
	}
	return ErrNotOffered
}

func natpmpRequest(r Request, lease time.Duration) []byte {
	b := make([]byte, 12)
	b[1] = natpmpOpMapUDP
	binary.BigEndian.PutUint16(b[4:], r.Port)
	if lease != 0 {
		suggested := r.Port
		if r.External.IsValid() {
			suggested = r.External.Port()
		}
		binary.BigEndian.PutUint16(b[6:], suggested)
	}
	binary.BigEndian.PutUint32(b[8:], uint32(lease/time.Second)) // #nosec G115 -- 0 or RequestedLease
	return b
}

// natpmpResult checks the part that all answers share. Errors may be shorter
// than a full answer.
func natpmpResult(raw []byte, op byte, length int) error {
	if len(raw) < natpmpErrorLen || len(raw) > length || raw[0] != 0 || raw[1] != natpmpAnswerBit|op {
		return errNATPMPIgnored
	}
	switch binary.BigEndian.Uint16(raw[2:]) {
	case 0:
		if len(raw) != length {
			return errNATPMPIgnored
		}
		return nil
	case natpmpUnsuppVersion, natpmpUnsuppOpcode:
		return ErrNotOffered
	default:
		return fmt.Errorf("%w: nat-pmp result", ErrRefused)
	}
}

func natpmpParseAddress(raw []byte) (netip.Addr, error) {
	if err := natpmpResult(raw, natpmpOpAddress, natpmpAddressLen); err != nil {
		return netip.Addr{}, err
	}
	return netip.AddrFrom4([4]byte(raw[8:12])), nil
}

func natpmpParseMap(raw []byte, internal uint16, deleting bool) (uint16, time.Duration, error) {
	if err := natpmpResult(raw, natpmpOpMapUDP, natpmpMapLen); err != nil {
		return 0, 0, err
	}
	port := binary.BigEndian.Uint16(raw[10:])
	if binary.BigEndian.Uint16(raw[8:]) != internal || port == 0 && !deleting {
		return 0, 0, errNATPMPIgnored
	}
	return port, time.Duration(binary.BigEndian.Uint32(raw[12:])) * time.Second, nil
}
