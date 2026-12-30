//go:build linux

package localapi

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

func readPeerCredentials(conn *net.UnixConn) (*peerCredentials, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var credentialErr error
	err = raw.Control(func(fd uintptr) {
		cred, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	var peer *peerCredentials
	if cred != nil {
		peer = &peerCredentials{uid: cred.Uid, gid: cred.Gid, groups: []uint32{cred.Gid}}
	}
	if err != nil || credentialErr != nil || cred == nil || cred.Pid <= 0 {
		return peer, errors.New("localapi: read peer credentials")
	}
	return peer, nil
}
