//go:build windows

package localclient

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// DefaultSocket is the pipe of the agent (ADR-218).
const DefaultSocket = `\\.\pipe\ProtectedPrefix\Administrators\Zedhub\agent`

const (
	dialTimeout = 10 * time.Second // Initial value, P1-11 connect bound.
	dialRetry   = 10 * time.Millisecond

	// pipeAccess is what the access list of the pipe gives an operator. It does
	// not ask for the right to serve the pipe, which operators do not have.
	pipeAccess = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE
)

// trustedOwner is replaced only by TrustForTest.
var trustedOwner = systemOwner

func systemOwner(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// TrustForTest also accepts a pipe of the account that runs the test, which need
// not be an administrator.
func TrustForTest(t testing.TB) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	trustedOwner = func(sid *windows.SID) bool { return systemOwner(sid) || sid.Equals(user.User.Sid) }
	t.Cleanup(func() { trustedOwner = systemOwner })
}

type pipeAddr string

func (pipeAddr) Network() string  { return "pipe" }
func (a pipeAddr) String() string { return string(a) }

type pipeConn struct {
	*os.File
	path pipeAddr
}

func (c pipeConn) LocalAddr() net.Addr  { return c.path }
func (c pipeConn) RemoteAddr() net.Addr { return c.path }

func dialLocal(ctx context.Context, _, path string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	for {
		// Anonymous: the server cannot act as the caller.
		h, err := windows.CreateFile(name, pipeAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
		if err == nil {
			if err := checkPipe(h); err != nil {
				_ = windows.CloseHandle(h)
				return nil, err
			}
			return pipeConn{File: os.NewFile(uintptr(h), "agent"), path: pipeAddr(path)}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(dialRetry):
		}
	}
}

// checkPipe refuses a pipe of another account before a secret goes through it
// (AB-20, AB-21).
func checkPipe(h windows.Handle) error {
	kind, err := windows.GetFileType(h)
	if err != nil || kind != windows.FILE_TYPE_PIPE {
		return windows.ERROR_ACCESS_DENIED
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return windows.ERROR_ACCESS_DENIED
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !trustedOwner(owner) {
		return windows.ERROR_ACCESS_DENIED
	}
	return nil
}
