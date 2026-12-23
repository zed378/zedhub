package main

import (
	"encoding/binary"
	"net/netip"
)

// RFC 6887 constants (sections 7, 7.4, 11.1).
const (
	pcpVersion       = 2
	pcpResponseBit   = 0x80
	pcpOpcodeMAP     = 1
	pcpHeaderLen     = 24
	pcpMapLen        = 60
	pcpProtocolUDP   = 17
	pcpOptionMandMin = 128

	pcpSuccess          = 0
	pcpUnsuppVersion    = 1
	pcpNotAuthorized    = 2
	pcpMalformedRequest = 3
	pcpUnsuppOpcode     = 4
	pcpUnsuppOption     = 5
	pcpMalformedOption  = 6
	pcpNoResources      = 8
	pcpUnsuppProtocol   = 9
	pcpAddressMismatch  = 12
)

func (s *server) handlePCP(pkt []byte, fromIP netip.Addr, refuseOnly bool) []byte {
	if len(pkt) < 2 || len(pkt) > maxDatagram || (pkt[1]&pcpResponseBit) != 0 {
		return nil
	}
	if refuseOnly {
		if pkt[0] != pcpVersion || (pkt[1]&0x7f) != pcpOpcodeMAP || len(pkt) < pcpMapLen || len(pkt)%4 != 0 {
			return nil
		}
		s.recordDeny()
		return s.pcpMapError(pkt[:pcpMapLen], pcpNotAuthorized)
	}
	// RFC 6887 section 9: reply with version 2, R=1, opcode=0, UNSUPP_VERSION.
	if pkt[0] != pcpVersion {
		return s.pcpHeaderResp(0, pcpUnsuppVersion, 0)
	}
	if len(pkt) < pcpHeaderLen {
		return nil
	}
	opcode := pkt[1] & 0x7f
	if opcode != pcpOpcodeMAP {
		return s.pcpHeaderResp(opcode, pcpUnsuppOpcode, 0)
	}
	if len(pkt) < pcpMapLen || len(pkt)%4 != 0 {
		return s.pcpHeaderResp(pcpOpcodeMAP, pcpMalformedRequest, 0)
	}
	if optErr := validatePCPOptions(pkt[pcpMapLen:]); optErr != pcpSuccess {
		return s.pcpMapError(pkt[:pcpMapLen], optErr)
	}

	var clientBytes [16]byte
	copy(clientBytes[:], pkt[8:24])
	clientAddr := netip.AddrFrom16(clientBytes)
	if !clientAddr.Is4In6() || clientAddr.Unmap() != fromIP {
		s.recordDeny()
		return s.pcpMapError(pkt[:pcpMapLen], pcpAddressMismatch)
	}

	reqLifetime := binary.BigEndian.Uint32(pkt[4:8])
	var nonce [12]byte
	copy(nonce[:], pkt[24:36])
	proto := pkt[36]
	intPort := binary.BigEndian.Uint16(pkt[40:42])
	sugPort := binary.BigEndian.Uint16(pkt[42:44])

	if proto != pcpProtocolUDP {
		return s.pcpMapError(pkt[:pcpMapLen], pcpUnsuppProtocol)
	}
	if reqLifetime == 0 {
		return s.handlePCPDelete(pkt[:pcpMapLen], fromIP, intPort, nonce)
	}
	if intPort == 0 {
		return s.pcpMapError(pkt[:pcpMapLen], pcpMalformedRequest)
	}

	lease := min(reqLifetime, s.cfg.lease)
	m, status := s.store.upsertInternal(fromIP, intPort, s.cfg.externalPort, sugPort, nonce, true, lease, s.now())
	switch status {
	case upsertNonceMismatch:
		s.recordDeny()
		return s.pcpMapError(pkt[:pcpMapLen], pcpNotAuthorized)
	case upsertFull:
		s.recordDeny()
		return s.pcpMapError(pkt[:pcpMapLen], pcpNoResources)
	case upsertAdded:
		s.recordChange("add", m)
	case upsertRenewed:
		s.recordChange("renew", m)
	}
	return s.pcpMapSuccess(nonce, intPort, m.extPort, s.cfg.external, m.lease)
}

func (s *server) handlePCPDelete(req []byte, fromIP netip.Addr, intPort uint16, nonce [12]byte) []byte {
	if intPort == 0 {
		for _, m := range s.store.deleteAllForIP(fromIP) {
			s.recordChange("delete", m)
		}
		return s.pcpMapSuccess(nonce, 0, 0, netip.IPv4Unspecified(), 0)
	}
	deleted, found, mismatch := s.store.deleteInternal(fromIP, intPort, nonce, true)
	if mismatch {
		s.recordDeny()
		return s.pcpMapError(req, pcpNotAuthorized)
	}
	if found {
		s.recordChange("delete", deleted)
	}
	// RFC 6887 section 15.1: successful delete returns lifetime 0, port 0, zero IP.
	return s.pcpMapSuccess(nonce, intPort, 0, netip.IPv4Unspecified(), 0)
}

func validatePCPOptions(opts []byte) byte {
	for len(opts) > 0 {
		if len(opts) < 4 {
			return pcpMalformedOption
		}
		code := opts[0]
		optLen := int(binary.BigEndian.Uint16(opts[2:4]))
		padded := (optLen + 3) &^ 3
		if 4+padded > len(opts) {
			return pcpMalformedOption
		}
		if code < pcpOptionMandMin {
			return pcpUnsuppOption
		}
		opts = opts[4+padded:]
	}
	return pcpSuccess
}

func (s *server) pcpHeaderResp(opcode, result byte, lifetime uint32) []byte {
	resp := make([]byte, pcpHeaderLen)
	resp[0] = pcpVersion
	resp[1] = pcpResponseBit | opcode
	resp[3] = result
	binary.BigEndian.PutUint32(resp[4:8], lifetime)
	binary.BigEndian.PutUint32(resp[8:12], s.epoch())
	return resp
}

func (s *server) pcpMapError(req []byte, result byte) []byte {
	resp := make([]byte, pcpMapLen)
	resp[0] = pcpVersion
	resp[1] = pcpResponseBit | pcpOpcodeMAP
	resp[3] = result
	binary.BigEndian.PutUint32(resp[8:12], s.epoch())
	copy(resp[24:60], req[24:60])
	return resp
}

func (s *server) pcpMapSuccess(nonce [12]byte, intPort, extPort uint16, extIP netip.Addr, lifetime uint32) []byte {
	resp := make([]byte, pcpMapLen)
	resp[0] = pcpVersion
	resp[1] = pcpResponseBit | pcpOpcodeMAP
	resp[3] = pcpSuccess
	binary.BigEndian.PutUint32(resp[4:8], lifetime)
	binary.BigEndian.PutUint32(resp[8:12], s.epoch())
	copy(resp[24:36], nonce[:])
	resp[36] = pcpProtocolUDP
	binary.BigEndian.PutUint16(resp[40:42], intPort)
	binary.BigEndian.PutUint16(resp[42:44], extPort)
	resp[54], resp[55] = 0xff, 0xff
	v4 := extIP.As4()
	copy(resp[56:60], v4[:])
	return resp
}
