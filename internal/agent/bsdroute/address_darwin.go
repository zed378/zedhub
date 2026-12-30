//go:build darwin

package bsdroute

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrAddress reports a failed address or interface change without host details (AB-21).
var ErrAddress = errors.New("bsdroute: interface change failed")

// AddAddress gives the point-to-point interface ifName one address.
func AddAddress(ifName string, p netip.Prefix) error { return changeAddress(ifName, p, true) }

// DeleteAddress removes one address. An address that is already gone is no error.
func DeleteAddress(ifName string, p netip.Prefix) error { return changeAddress(ifName, p, false) }

func changeAddress(ifName string, p netip.Prefix, add bool) error {
	r, err := newAddressRequest(ifName, p, add)
	if err != nil {
		return err
	}
	fd, err := controlSocket(r.family)
	if err != nil {
		return ErrAddress
	}
	defer func() { _ = unix.Close(fd) }()
	if err := ioctl(fd, r.number, r.data); err != nil && (add || !errors.Is(err, unix.EADDRNOTAVAIL)) {
		return ErrAddress
	}
	return nil
}

// SetUp marks the interface as up.
func SetUp(ifName string) error {
	if ifName == "" || len(ifName) >= ifNameSize {
		return ErrInvalidRoute
	}
	fd, err := controlSocket(unix.AF_INET)
	if err != nil {
		return ErrAddress
	}
	defer func() { _ = unix.Close(fd) }()
	request := make([]byte, ifNameSize+sockaddr4Size) // struct ifreq
	copy(request, ifName)
	if ioctl(fd, unix.SIOCGIFFLAGS, request) != nil {
		return ErrAddress
	}
	flags := request[ifNameSize:]
	binary.LittleEndian.PutUint16(flags, binary.LittleEndian.Uint16(flags)|unix.IFF_UP)
	if ioctl(fd, unix.SIOCSIFFLAGS, request) != nil {
		return ErrAddress
	}
	return nil
}

func controlSocket(family int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(fd)
	return fd, nil
}

func ioctl(fd int, number uint, data []byte) error {
	// x/sys exports no wrapper for these requests, and libSystem needs cgo.
	//lint:ignore SA1019 see above
	trap := uintptr(unix.SYS_IOCTL)                                                                    //nolint:staticcheck // SA1019, see above
	_, _, errno := unix.Syscall(trap, uintptr(fd), uintptr(number), uintptr(unsafe.Pointer(&data[0]))) // #nosec G103 -- the request number fixes the length of data
	runtime.KeepAlive(data)
	if errno != 0 {
		return errno
	}
	return nil
}
