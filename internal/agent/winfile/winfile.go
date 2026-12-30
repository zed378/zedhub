//go:build windows

// Package winfile keeps the files of the agent out of reach of other local users
// on Windows (ADR-218). It plays the part that owner-only modes play on Linux.
package winfile

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// ErrUnsafe refuses a file or folder that somebody else could read or change.
	// It never names the file, because callers put it into their answers (AB-21).
	ErrUnsafe = errors.New("winfile: unsafe file, folder or access list")
	// ErrStorage reports a failed operation on a safe object.
	ErrStorage = errors.New("winfile: storage operation failed")
	// ErrLocked reports that another process holds the lock.
	ErrLocked = errors.New("winfile: lock is held")
)

const (
	// lockWait is the budget of the Linux file lock (ADR-141).
	lockWait  = 5 * time.Second
	lockRetry = 10 * time.Millisecond

	// changeAccess lets a user alter the object or what is in it.
	changeAccess = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
		takeoverAccess
	// takeoverAccess lets a user replace the object or what is in it.
	takeoverAccess = fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

	allAccess = windows.ACCESS_MASK(^uint32(0))

	fileDeleteChild = 0x40
)

// Trust is the set of accounts that may own and use protected files.
type Trust struct {
	users []*windows.SID
	// owners may own a parent folder, and nothing else.
	owners []*windows.SID
	acl    string
}

// System trusts SYSTEM and Administrators, the accounts that can take over the
// agent anyway.
func System() (*Trust, error) { return trust() }

func trust(extra ...*windows.SID) (*Trust, error) {
	t := &Trust{acl: "D:P"}
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			return nil, ErrStorage
		}
		t.users = append(t.users, sid)
	}
	t.users = append(t.users, extra...)
	for _, sid := range t.users {
		t.acl += "(A;OICI;FA;;;" + sid.String() + ")"
	}
	// Windows itself owns the root of the drive and some system folders.
	installer, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
	if err != nil {
		return nil, ErrStorage
	}
	t.owners = append(slices.Clone(t.users), installer)
	return t, nil
}

func contains(set []*windows.SID, sid *windows.SID) bool {
	return sid != nil && slices.ContainsFunc(set, sid.Equals)
}

func (t *Trust) attributes() (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(t.acl)
	if err != nil {
		return nil, ErrStorage
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// check compares owner and access list of an open object. Accounts outside the
// trusted set may have no access right that is in denied.
func check(h windows.Handle, owners, users []*windows.SID, denied windows.ACCESS_MASK, protected bool) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ErrUnsafe
	}
	owner, _, err := sd.Owner()
	if err != nil || !contains(owners, owner) {
		return ErrUnsafe
	}
	control, _, err := sd.Control()
	if err != nil || protected && control&windows.SE_DACL_PROTECTED == 0 {
		return ErrUnsafe
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil { // Without a list everybody has every right.
		return ErrUnsafe
	}
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return ErrUnsafe
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return ErrUnsafe
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 && denied != allAccess {
			continue // It gives rights on what is created below, not on this folder.
		}
		// #nosec G103 -- the SID starts at SidStart, as the Windows API defines.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !contains(users, sid) && ace.Mask&denied != 0 {
			return ErrUnsafe
		}
	}
	return nil
}

func open(path string, access, share, disposition, flags uint32, sa *windows.SecurityAttributes) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, ErrUnsafe
	}
	return windows.CreateFile(name, access, share, sa, disposition, flags|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func information(h windows.Handle) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return info, ErrUnsafe
	}
	return info, nil
}

// Dir is an open, verified folder. While it is open, nobody can rename or
// replace the folder or one above it, so names in it stay safe to use.
type Dir struct {
	path  string
	trust *Trust
	held  []windows.Handle
}

// OpenDir verifies the folder and everything above it. It creates the last
// missing folders, protected, but never repairs an existing one.
func (t *Trust) OpenDir(path string, create bool) (_ *Dir, err error) {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path[2:], ":") {
		return nil, ErrUnsafe
	}
	d := &Dir{path: path, trust: t}
	defer func() {
		if err != nil {
			_ = d.Close()
		}
	}()
	current := volume + `\`
	parts := strings.Split(strings.TrimPrefix(path, current), `\`)
	if parts[0] == "" {
		return nil, ErrUnsafe
	}
	if err := d.hold(current, false); err != nil {
		return nil, err
	}
	for i, part := range parts {
		current = filepath.Join(current, part)
		last := i == len(parts)-1
		err := d.hold(current, last)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && create {
			sa, saErr := t.attributes()
			if saErr != nil {
				return nil, saErr
			}
			name, nameErr := windows.UTF16PtrFromString(current)
			if nameErr != nil {
				return nil, ErrUnsafe
			}
			if mkErr := windows.CreateDirectory(name, sa); mkErr != nil && !errors.Is(mkErr, windows.ERROR_ALREADY_EXISTS) {
				return nil, ErrStorage
			}
			err = d.hold(current, true)
		}
		if err != nil {
			return nil, ErrUnsafe
		}
	}
	return d, nil
}

func (d *Dir) hold(path string, private bool) error {
	// Without FILE_SHARE_DELETE nobody can rename the folder.
	h, err := open(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, nil)
	if err != nil {
		return err
	}
	d.held = append(d.held, h)
	info, err := information(h)
	if err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return ErrUnsafe
	}
	if private {
		return check(h, d.trust.users, d.trust.users, allAccess, true)
	}
	return check(h, d.trust.owners, d.trust.owners, takeoverAccess, false)
}

// Close releases the folder.
func (d *Dir) Close() error {
	var err error
	for _, h := range slices.Backward(d.held) {
		err = errors.Join(err, windows.CloseHandle(h))
	}
	d.held = nil
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (d *Dir) join(name string) (string, error) {
	if len(d.held) == 0 || name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:*?"<>|`) {
		return "", ErrUnsafe
	}
	return filepath.Join(d.path, name), nil
}

// verifyFile accepts one regular file without a second name.
func (d *Dir) verifyFile(h windows.Handle) (size int64, err error) {
	info, err := information(h)
	if err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.NumberOfLinks != 1 {
		return 0, ErrUnsafe
	}
	return int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow), check(h, d.trust.users, d.trust.users, allAccess, false)
}

// Read returns a private file of at most limit bytes. The error matches
// os.ErrNotExist when there is none.
func (d *Dir) Read(name string, limit int64) ([]byte, error) {
	path, err := d.join(name)
	if err != nil {
		return nil, err
	}
	h, err := open(path, windows.GENERIC_READ, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0, nil)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, ErrStorage
	}
	f := os.NewFile(uintptr(h), "")
	defer func() { _ = f.Close() }()
	size, err := d.verifyFile(h)
	if err != nil {
		return nil, err
	}
	return readAll(f, size, limit)
}

func readAll(f *os.File, size, limit int64) ([]byte, error) {
	if size < 1 || size > limit {
		return nil, ErrUnsafe
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != size {
		clear(data)
		return nil, ErrStorage
	}
	return data, nil
}

// Exists reports whether something has this name, safe or not.
func (d *Dir) Exists(name string) (bool, error) {
	path, err := d.join(name)
	if err != nil {
		return false, err
	}
	_, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ErrStorage
	}
	return true, nil
}

// Write stores a private file in one step: a reader sees the old or the new
// content. Without replace an existing file stays and Write fails.
func (d *Dir) Write(prefix, name string, data []byte, replace bool) error {
	path, err := d.join(name)
	if err != nil {
		return err
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return ErrStorage
	}
	temp, err := d.join(prefix + hex.EncodeToString(suffix[:]) + ".tmp")
	if err != nil {
		return err
	}
	sa, err := d.trust.attributes()
	if err != nil {
		return err
	}
	h, err := open(temp, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, sa)
	if err != nil {
		return ErrStorage
	}
	f := os.NewFile(uintptr(h), "")
	_, err = d.verifyFile(h)
	if err == nil {
		_, err = f.Write(data)
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(temp)
		return ErrStorage
	}
	if err := rename(temp, path, replace); err != nil {
		_ = os.Remove(temp)
		return ErrStorage
	}
	stored, err := d.Read(name, int64(len(data)))
	defer clear(stored)
	if err != nil || !bytes.Equal(stored, data) {
		return ErrStorage
	}
	return nil
}

// Rename gives a private file another, unused name.
func (d *Dir) Rename(from, to string) error {
	source, err := d.join(from)
	if err != nil {
		return err
	}
	target, err := d.join(to)
	if err != nil {
		return err
	}
	if err := d.verifyName(source); err != nil {
		return err
	}
	return rename(source, target, false)
}

func rename(from, to string, replace bool) error {
	source, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return ErrUnsafe
	}
	target, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return ErrUnsafe
	}
	// Write-through returns only when the new name is on the disk.
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if windows.MoveFileEx(source, target, flags) != nil {
		return ErrStorage
	}
	return nil
}

func (d *Dir) verifyName(path string) error {
	h, err := open(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0, nil)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return os.ErrNotExist
	}
	if err != nil {
		return ErrStorage
	}
	_, err = d.verifyFile(h)
	return errors.Join(err, windows.CloseHandle(h))
}

// Verify checks a private file without reading it.
func (d *Dir) Verify(name string) error {
	path, err := d.join(name)
	if err != nil {
		return err
	}
	return d.verifyName(path)
}

// Remove deletes a private file. A missing file is no error.
func (d *Dir) Remove(name string) error {
	path, err := d.join(name)
	if err != nil {
		return err
	}
	if err := d.verifyName(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if os.Remove(path) != nil {
		return ErrStorage
	}
	return nil
}

// Names lists the folder and fails beyond limit entries.
func (d *Dir) Names(limit int) ([]string, error) {
	if len(d.held) == 0 {
		return nil, ErrUnsafe
	}
	f, err := os.Open(d.path)
	if err != nil {
		return nil, ErrStorage
	}
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > limit {
		return nil, ErrStorage
	}
	return names, nil
}

// Lock is an exclusive lock that ends with the process.
type Lock struct{ h windows.Handle }

// Lock takes the lock with this name. With wait it tries for the budget of
// ADR-141, otherwise once.
func (d *Dir) Lock(name string, wait bool) (*Lock, error) {
	path, err := d.join(name)
	if err != nil {
		return nil, err
	}
	sa, err := d.trust.attributes()
	if err != nil {
		return nil, err
	}
	// Sharing stays on for others, because a virus scanner that opens the file
	// must not look like a second agent. The byte lock decides.
	h, err := open(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, sa)
	if err != nil {
		return nil, ErrStorage
	}
	if _, err := d.verifyFile(h); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	deadline := time.Now().Add(lockWait)
	for {
		err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
		if err == nil {
			return &Lock{h: h}, nil
		}
		held := errors.Is(err, windows.ERROR_LOCK_VIOLATION)
		if held && wait && time.Now().Before(deadline) {
			time.Sleep(lockRetry)
			continue
		}
		_ = windows.CloseHandle(h)
		if held {
			return nil, ErrLocked
		}
		return nil, ErrStorage
	}
}

// Close releases the lock.
func (l *Lock) Close() error {
	if l.h == windows.InvalidHandle {
		return nil
	}
	h := l.h
	l.h = windows.InvalidHandle
	if windows.CloseHandle(h) != nil {
		return ErrStorage
	}
	return nil
}

// ReadShared returns a file that others may read but not change, such as a CA
// bundle.
func (t *Trust) ReadShared(path string, limit int64) ([]byte, error) {
	return t.readFile(path, limit, changeAccess)
}

// ReadPrivate returns a file that nobody else may read or change, outside the
// folder of the agent.
func (t *Trust) ReadPrivate(path string, limit int64) ([]byte, error) {
	return t.readFile(path, limit, allAccess)
}

// holdParents opens and checks every folder above a file, its own folder first.
func (t *Trust) holdParents(path string) (*Dir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(filepath.VolumeName(path)) != 2 || strings.Contains(path[2:], ":") {
		return nil, ErrUnsafe
	}
	d := &Dir{path: filepath.Dir(path), trust: t}
	for parent := d.path; ; parent = filepath.Dir(parent) {
		if d.hold(parent, false) != nil {
			return nil, errors.Join(ErrUnsafe, d.Close())
		}
		if parent == filepath.Dir(parent) {
			return d, nil
		}
	}
}

// CheckProgram accepts a program that only trusted accounts can change, as a
// service of SYSTEM needs. Its folder must be closed to others too, because
// Windows loads libraries from there.
func (t *Trust) CheckProgram(path string) (err error) {
	d, err := t.holdParents(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	if err := check(d.held[0], t.owners, t.owners, changeAccess, false); err != nil {
		return err
	}
	h, err := open(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0, nil)
	if err != nil {
		return ErrUnsafe
	}
	defer func() { _ = windows.CloseHandle(h) }()
	info, err := information(h)
	if err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.NumberOfLinks != 1 {
		return ErrUnsafe
	}
	return check(h, t.owners, t.owners, changeAccess, false)
}

func (t *Trust) readFile(path string, limit int64, denied windows.ACCESS_MASK) (_ []byte, err error) {
	d, err := t.holdParents(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	h, err := open(path, windows.GENERIC_READ, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0, nil)
	if err != nil {
		return nil, ErrUnsafe
	}
	f := os.NewFile(uintptr(h), "")
	defer func() { _ = f.Close() }()
	info, err := information(h)
	if err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.NumberOfLinks != 1 {
		return nil, ErrUnsafe
	}
	if err := check(h, t.users, t.users, denied, false); err != nil {
		return nil, err
	}
	return readAll(f, int64(info.FileSizeHigh)<<32|int64(info.FileSizeLow), limit)
}

// current is replaced only by UseForTest.
var current = System

// StateLock serializes the readers and writers of the state folder. On Linux the
// folder itself is locked.
const StateLock = "state.lock"

// State is the state folder of the agent with its lock held.
type State struct {
	*Dir
	lock *Lock
}

// OpenState opens the state folder, and creates it when it is missing. With wait
// it waits for the lock.
func OpenState(path string, wait bool) (*State, error) {
	t, err := current()
	if err != nil {
		return nil, err
	}
	d, err := t.OpenDir(path, true)
	if err != nil {
		return nil, err
	}
	l, err := d.Lock(StateLock, wait)
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	return &State{Dir: d, lock: l}, nil
}

// Close releases the lock and the folder.
func (s *State) Close() error { return errors.Join(s.lock.Close(), s.Dir.Close()) }

// OpenProtected opens a protected folder without its lock.
func OpenProtected(path string, create bool) (*Dir, error) {
	t, err := current()
	if err != nil {
		return nil, err
	}
	return t.OpenDir(path, create)
}

// ReadShared reads a file that others may read but not change.
func ReadShared(path string, limit int64) ([]byte, error) {
	t, err := current()
	if err != nil {
		return nil, err
	}
	return t.ReadShared(path, limit)
}

// ReadPrivate reads a file that nobody else may read or change.
func ReadPrivate(path string, limit int64) ([]byte, error) {
	t, err := current()
	if err != nil {
		return nil, err
	}
	return t.ReadPrivate(path, limit)
}

// CheckProgram checks a program with the accounts that System trusts.
func CheckProgram(path string) error {
	t, err := current()
	if err != nil {
		return err
	}
	return t.CheckProgram(path)
}

// ReadOwn reads a file that nobody but the caller, SYSTEM and Administrators may
// read or change.
func ReadOwn(path string, limit int64) ([]byte, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, ErrStorage
	}
	t, err := trust(user.User.Sid)
	if err != nil {
		return nil, err
	}
	return t.ReadPrivate(path, limit)
}

// UseForTest also trusts the account that runs the test, which need not be an
// administrator, and returns the path of a state folder for it.
func UseForTest(t testing.TB) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Other software may open the temporary folder to more accounts, which this
	// package refuses.
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp(cache, "zedhub-test-")
	if err != nil {
		t.Fatal(err)
	}
	current = func() (*Trust, error) { return trust(user.User.Sid) }
	t.Cleanup(func() {
		current = System
		_ = os.RemoveAll(base)
	})
	return filepath.Join(base, "Zedhub", "agent")
}
