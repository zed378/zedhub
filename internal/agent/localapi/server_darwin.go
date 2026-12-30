//go:build darwin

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
	var cred *unix.Xucred
	var credentialErr error
	err = raw.Control(func(fd uintptr) {
		cred, credentialErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	})
	if err != nil || credentialErr != nil || cred == nil {
		return nil, errors.New("localapi: read peer credentials")
	}
	return xucredPeer(cred.Version, cred.Uid, int(cred.Ngroups), cred.Groups[:])
}
