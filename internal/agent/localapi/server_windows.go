//go:build windows

package localapi

import (
	"errors"
	"net"
	"os/user"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"
)

// DefaultPath is the pipe of the agent. Windows lets only administrators create
// a name below this prefix, so no other program can take it first (ADR-218).
const DefaultPath = `\\.\pipe\ProtectedPrefix\Administrators\Zedhub\agent`

const (
	// serverAccess gives SYSTEM and Administrators everything. Administrators
	// own the pipe, which the client checks before it sends a secret.
	serverAccess = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	// operatorAccess is to read, write, wait and see the owner. The usual right
	// to write is left out on purpose: it includes the right to serve the same
	// pipe, and so to receive the requests of an administrator (AB-20).
	operatorAccess = "(A;;0x120083;;;"
)

type transport struct{ descriptor string }

func newTransport(operatorGroup string) (transport, error) {
	if operatorGroup == "" {
		return transport{descriptor: serverAccess}, nil
	}
	g, err := user.LookupGroup(operatorGroup)
	if err != nil {
		return transport{}, errors.New("localapi: operator group lookup failed")
	}
	sid, err := windows.StringToSid(g.Gid)
	if err != nil {
		return transport{}, errors.New("localapi: invalid operator group")
	}
	return transport{descriptor: serverAccess + operatorAccess + sid.String() + ")"}, nil
}

// bind fails when the pipe exists, so there is one server.
func (s *Server) bind() error {
	sd, err := windows.SecurityDescriptorFromString(s.descriptor)
	if err != nil {
		return errors.New("localapi: invalid pipe access list")
	}
	config := namedpipe.ListenConfig{SecurityDescriptor: sd} // It always refuses remote clients.
	ln, err := config.Listen(s.cfg.Path)
	if err != nil {
		return errors.New("localapi: create pipe")
	}
	s.listener = ln
	return nil
}

func (s *Server) unbind() error { return s.listener.Close() }

func transientAccept(err error) bool {
	for _, code := range []windows.Errno{
		windows.ERROR_NO_DATA, windows.ERROR_BROKEN_PIPE, windows.ERROR_NO_SYSTEM_RESOURCES, windows.ERROR_NOT_ENOUGH_MEMORY,
	} {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

// authorized has nothing left to decide: Windows checked the access list of the
// pipe against the client before the connection existed.
func (*Server) authorized(net.Conn) bool { return true }
