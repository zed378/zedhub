//go:build linux

package localapi

import (
	"errors"
	"net"
	"os/user"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// DefaultPath is the socket of the agent.
const DefaultPath = "/run/zedhub/agent.sock"

type transport struct {
	groupGID uint32
	dirFD    int
	lockFD   int
	bound    unix.Stat_t
}

func newTransport(operatorGroup string) (transport, error) {
	if operatorGroup == "" {
		return transport{}, nil
	}
	g, err := user.LookupGroup(operatorGroup)
	if err != nil {
		return transport{}, errors.New("localapi: operator group lookup failed")
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil || gid == 0 {
		return transport{}, errors.New("localapi: invalid operator group")
	}
	return transport{groupGID: uint32(gid)}, nil
}

// bind creates the protected Unix socket in the ADR-059 order: verified
// directory descriptors, a lifetime lock, removal of only a root-owned stale
// socket, bind, no-follow ownership and mode changes, then a recheck.
func (s *Server) bind() (err error) {
	dir, name := filepath.Dir(s.cfg.Path), filepath.Base(s.cfg.Path)
	dirFD, err := openSocketDirectory(dir, s.groupGID)
	if err != nil {
		return err
	}
	lockFD := -1
	var ln *net.UnixListener
	defer func() {
		if err != nil {
			if ln != nil {
				_ = ln.Close()
			}
			if lockFD >= 0 {
				_ = unix.Close(lockFD)
			}
			_ = unix.Close(dirFD)
		}
	}()
	lockFD, err = unix.Openat(dirFD, name+".lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return errors.New("localapi: open socket lock")
	}
	var st unix.Stat_t
	if unix.Fstat(lockFD, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o7777 != 0o600 || st.Uid != 0 {
		return errors.New("localapi: unsafe socket lock")
	}
	if unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("localapi: socket already locked")
	}
	switch statErr := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case statErr == nil:
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 {
			return errors.New("localapi: existing socket path is unsafe")
		}
		if unix.Unlinkat(dirFD, name, 0) != nil {
			return errors.New("localapi: remove stale socket")
		}
	case !errors.Is(statErr, unix.ENOENT):
		return errors.New("localapi: inspect socket path")
	}

	oldUmask := unix.Umask(0o077)
	ln, err = net.ListenUnix("unix", &net.UnixAddr{Name: s.cfg.Path, Net: "unix"})
	unix.Umask(oldUmask)
	if err != nil {
		return errors.New("localapi: bind socket")
	}
	// Removal is by bound inode in Close, never by name alone (ADR-059).
	ln.SetUnlinkOnClose(false)
	var created unix.Stat_t
	if unix.Fstatat(dirFD, name, &created, unix.AT_SYMLINK_NOFOLLOW) != nil || created.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("localapi: socket verification failed")
	}
	mode := uint32(0o600)
	if s.groupGID != 0 {
		mode = 0o660
	}
	if unix.Fchownat(dirFD, name, 0, int(s.groupGID), unix.AT_SYMLINK_NOFOLLOW) != nil {
		return errors.New("localapi: set socket owner")
	}
	if unix.Fchmodat(dirFD, name, mode, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return errors.New("localapi: set socket mode")
	}
	var final unix.Stat_t
	if unix.Fstatat(dirFD, name, &final, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		final.Dev != created.Dev || final.Ino != created.Ino || final.Mode&unix.S_IFMT != unix.S_IFSOCK ||
		final.Mode&0o7777 != mode || final.Uid != 0 || final.Gid != s.groupGID {
		return errors.New("localapi: socket verification failed")
	}
	s.listener, s.dirFD, s.lockFD, s.bound = ln, dirFD, lockFD, final
	return nil
}

// openSocketDirectory opens the parent and the socket directory without
// following links and requires root ownership with no group or other write.
func openSocketDirectory(dir string, gid uint32) (int, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	parentFD, err := unix.Open(filepath.Dir(dir), flags, 0)
	if err != nil {
		return -1, errors.New("localapi: open socket parent directory")
	}
	defer func() { _ = unix.Close(parentFD) }()
	if err := verifyDirectory(parentFD); err != nil {
		return -1, err
	}
	base := filepath.Base(dir)
	created := false
	switch err := unix.Mkdirat(parentFD, base, 0o700); {
	case err == nil:
		created = true
	case !errors.Is(err, unix.EEXIST):
		return -1, errors.New("localapi: create socket directory")
	}
	fd, err := unix.Openat(parentFD, base, flags, 0)
	if err != nil {
		return -1, errors.New("localapi: open socket directory")
	}
	// A directory this call created is opened to the operator group for
	// traversal only (P1-11 section 11); an existing one is never changed.
	if created && gid != 0 {
		if unix.Fchown(fd, 0, int(gid)) != nil || unix.Fchmod(fd, 0o750) != nil {
			_ = unix.Close(fd)
			return -1, errors.New("localapi: set socket directory access")
		}
	}
	if err := verifyDirectory(fd); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func verifyDirectory(fd int) error {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 || st.Uid != 0 {
		return errors.New("localapi: unsafe socket directory")
	}
	return nil
}

func transientAccept(err error) bool {
	return errors.Is(err, unix.ECONNABORTED) || errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE)
}

func (s *Server) authorized(c net.Conn) bool {
	conn, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	var cred *unix.Ucred
	raw, err := conn.SyscallConn()
	if err != nil {
		s.logDenial(-1, -1)
		return false
	}
	var credentialErr error
	err = raw.Control(func(fd uintptr) {
		cred, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || credentialErr != nil || cred == nil || cred.Pid <= 0 {
		if cred == nil {
			s.logDenial(-1, -1)
		} else {
			s.logDenial(int64(cred.Uid), int64(cred.Gid))
		}
		return false
	}
	if cred.Uid == 0 {
		return true
	}
	if s.groupGID == 0 {
		s.logDenial(int64(cred.Uid), int64(cred.Gid))
		return false
	}
	if cred.Gid == s.groupGID {
		return true
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
	if err != nil {
		s.logDenial(int64(cred.Uid), int64(cred.Gid))
		return false
	}
	groups, err := u.GroupIds()
	if err != nil {
		s.logDenial(int64(cred.Uid), int64(cred.Gid))
		return false
	}
	for _, g := range groups {
		if g == strconv.FormatUint(uint64(s.groupGID), 10) {
			return true
		}
	}
	s.logDenial(int64(cred.Uid), int64(cred.Gid))
	return false
}

func (s *Server) logDenial(uid, gid int64) {
	s.cfg.Logger.Warn("local socket access denied", "event", "DET-09", "uid", uid, "gid", gid)
}

// unbind unlinks only the inode this server bound. The lock file stays, so a
// later daemon locks the same inode (ADR-059).
func (s *Server) unbind() error {
	name := filepath.Base(s.cfg.Path)
	var st unix.Stat_t
	if unix.Fstatat(s.dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Dev == s.bound.Dev && st.Ino == s.bound.Ino {
		_ = unix.Unlinkat(s.dirFD, name, 0)
	}
	err := s.listener.Close()
	_ = unix.Close(s.lockFD)
	_ = unix.Close(s.dirFD)
	return err
}
