//go:build windows

package wg

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	wintunFile = "wintun.dll"
	wintunMax  = 4 << 20
)

// wintunSums are the libraries of the signed release 0.14.1 (ADR-218).
var wintunSums = map[string]string{
	"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
	"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}

// ErrDriver reports that wintun.dll is missing or not the expected file.
var ErrDriver = errors.New("wg: wintun.dll next to the program is missing or not the expected release")

// CheckDriver compares wintun.dll with the built-in value and does not load it.
func CheckDriver() error {
	f, _, err := openDriver()
	if err != nil {
		return err
	}
	return f.Close()
}

func openDriver() (*os.File, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, "", ErrDriver
	}
	path := filepath.Join(filepath.Dir(exe), wintunFile)
	f, err := openVerified(path, wintunSums[runtime.GOARCH])
	return f, path, err
}

// openVerified returns the open file. While it is open, nobody can change,
// rename or delete it, so what is loaded is what was checked.
func openVerified(path, sum string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, ErrDriver
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, ErrDriver
	}
	f := os.NewFile(uintptr(h), path)
	hash := sha256.New()
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() && info.Size() <= wintunMax {
		_, err = io.Copy(hash, io.LimitReader(f, wintunMax+1))
	}
	if err != nil || sum == "" || hex.EncodeToString(hash.Sum(nil)) != sum {
		return nil, errors.Join(ErrDriver, f.Close())
	}
	return f, nil
}

// loadDriver loads the checked file by its full path. The Wintun package asks for
// the library by name afterwards and gets the one that is already loaded.
func loadDriver() error {
	f, path, err := openDriver()
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err != nil {
		return fmt.Errorf("load wintun.dll: %w", err)
	}
	return nil
}

// The agent gives its adapter the configured name.
const choosesAdapterName = true

func newHostNetwork() hostNetwork { return windowsNetwork{} }

func avoidTunnel(id uint64) { bypass.SetTunnel(id) }

func openAdapter(name string, mtu int) (tun.Device, string, uint64, error) {
	if err := loadDriver(); err != nil {
		return nil, "", 0, err
	}
	dev, err := tun.CreateTUNWithRequestedGUID(name, adapterGUID(name), mtu)
	if err != nil {
		return nil, "", 0, fmt.Errorf("create adapter: %w", err)
	}
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		return nil, "", 0, errors.Join(errDevice, dev.Close())
	}
	return dev, name, native.LUID(), nil
}

// adapterGUID gives a name always the same adapter identity. Windows keeps the
// network profile per identity and would otherwise collect one per start.
func adapterGUID(name string) *windows.GUID {
	sum := sha256.Sum256([]byte("zedhub-adapter-v1" + name))
	g := &windows.GUID{
		Data1: binary.LittleEndian.Uint32(sum[0:]),
		Data2: binary.LittleEndian.Uint16(sum[4:]),
		Data3: binary.LittleEndian.Uint16(sum[6:])&0x0fff | 0x8000, // version 8, own scheme
	}
	copy(g.Data4[:], sum[8:16])
	g.Data4[0] = g.Data4[0]&0x3f | 0x80
	return g
}
