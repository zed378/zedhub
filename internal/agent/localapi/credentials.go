package localapi

import "errors"

type peerCredentials struct {
	uid, gid     uint32
	groups       []uint32
	kernelGroups bool
}

func peerGroupAllowed(uid uint32, groups []uint32, operatorGID uint32) bool {
	if uid == 0 {
		return true
	}
	if operatorGID != 0 {
		for _, gid := range groups {
			if gid == operatorGID {
				return true
			}
		}
	}
	return false
}

func xucredPeer(version, uid uint32, count int, groups []uint32) (*peerCredentials, error) {
	// ADR-223, AB-20: Darwin xucred ABI version 0 carries at most 16 groups.
	if version != 0 || count < 1 || count > 16 || count > len(groups) {
		return nil, errors.New("localapi: invalid peer credentials")
	}
	return &peerCredentials{uid: uid, gid: groups[0], groups: groups[:count], kernelGroups: true}, nil
}
