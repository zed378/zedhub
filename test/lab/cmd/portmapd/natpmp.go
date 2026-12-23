package main

import (
	"encoding/binary"
	"net/netip"
)

// RFC 6886 constants (sections 3.2, 3.3, 3.5).
const (
	natpmpVersion        = 0
	natpmpResponseBit    = 0x80
	natpmpOpcodeExternal = 0
	natpmpOpcodeUDP      = 1

	natpmpSuccess       = 0
	natpmpUnsuppVersion = 1
	natpmpOutOfResource = 4
	natpmpUnsuppOpcode  = 5
)

func (s *server) handleNATPMP(pkt []byte, fromIP netip.Addr) []byte {
	if len(pkt) < 2 || len(pkt) > maxDatagram || (pkt[1]&natpmpResponseBit) != 0 {
		return nil
	}
	// RFC 6886 section 3.5: 8-byte answer with version 0, 128|opcode, result 1.
	if pkt[0] != natpmpVersion {
		return s.natpmpShortResp(pkt[1], natpmpUnsuppVersion)
	}
	opcode := pkt[1]
	switch opcode {
	case natpmpOpcodeExternal:
		if len(pkt) != 2 {
			return nil
		}
		resp := make([]byte, 12)
		resp[0] = natpmpVersion
		resp[1] = natpmpResponseBit | natpmpOpcodeExternal
		binary.BigEndian.PutUint16(resp[2:4], natpmpSuccess)
		binary.BigEndian.PutUint32(resp[4:8], s.epoch())
		v4 := s.cfg.external.As4()
		copy(resp[8:12], v4[:])
		return resp
	case natpmpOpcodeUDP:
		if len(pkt) != 12 {
			return nil
		}
		intPort := binary.BigEndian.Uint16(pkt[4:6])
		sugPort := binary.BigEndian.Uint16(pkt[6:8])
		reqLifetime := binary.BigEndian.Uint32(pkt[8:12])
		if reqLifetime == 0 {
			if intPort == 0 && sugPort == 0 {
				for _, m := range s.store.deleteAllForIP(fromIP) {
					s.recordChange("delete", m)
				}
				return s.natpmpMapResp(natpmpSuccess, 0, 0, 0)
			}
			if deleted, found, _ := s.store.deleteInternal(fromIP, intPort, [12]byte{}, false); found {
				s.recordChange("delete", deleted)
			}
			return s.natpmpMapResp(natpmpSuccess, intPort, 0, 0)
		}
		if intPort == 0 {
			return s.natpmpMapResp(natpmpOutOfResource, 0, 0, 0)
		}
		lease := min(reqLifetime, s.cfg.lease)
		m, status := s.store.upsertInternal(fromIP, intPort, s.cfg.externalPort, sugPort, [12]byte{}, false, lease, s.now())
		switch status {
		case upsertFull:
			s.recordDeny()
			return s.natpmpMapResp(natpmpOutOfResource, intPort, 0, 0)
		case upsertAdded:
			s.recordChange("add", m)
		case upsertRenewed:
			s.recordChange("renew", m)
		}
		return s.natpmpMapResp(natpmpSuccess, intPort, m.extPort, m.lease)
	default:
		return s.natpmpShortResp(opcode, natpmpUnsuppOpcode)
	}
}

func (s *server) natpmpShortResp(opcode byte, result uint16) []byte {
	resp := make([]byte, 8)
	resp[0] = natpmpVersion
	resp[1] = natpmpResponseBit | opcode
	binary.BigEndian.PutUint16(resp[2:4], result)
	binary.BigEndian.PutUint32(resp[4:8], s.epoch())
	return resp
}

func (s *server) natpmpMapResp(result uint16, intPort, extPort uint16, lifetime uint32) []byte {
	resp := make([]byte, 16)
	resp[0] = natpmpVersion
	resp[1] = natpmpResponseBit | natpmpOpcodeUDP
	binary.BigEndian.PutUint16(resp[2:4], result)
	binary.BigEndian.PutUint32(resp[4:8], s.epoch())
	binary.BigEndian.PutUint16(resp[8:10], intPort)
	binary.BigEndian.PutUint16(resp[10:12], extPort)
	binary.BigEndian.PutUint32(resp[12:16], lifetime)
	return resp
}
