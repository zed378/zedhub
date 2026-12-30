//go:build linux || darwin

package resolverfiles

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/agent/posixfs"
	"golang.org/x/sys/unix"
)

const (
	// /etc is a symlink on macOS, so default to the real directory (ADR-223).
	defaultZoneDir = "/private/etc/resolver"
	zoneDirMode    = 0o755
	zoneFileMode   = 0o644
	stateDirMode   = 0o700
	stateFileMode  = 0o600
	maxZoneBytes   = 4 << 10
	maxDirEntries  = 4096
	tempPrefix     = ".zedhub-"
	stateTmpPrefix = ".zedhub-dns-"
	stateTmpSuffix = ".tmp"
	maxTempTries   = 5
)

var (
	// ErrConflict reports a foreign file in a wanted zone; nothing was changed (AB-17).
	ErrConflict = errors.New("resolverfiles: zone file conflict")
	// ErrModified reports that a recorded zone file was edited externally and left untouched (AB-17).
	ErrModified = errors.New("resolverfiles: zone file was modified externally")

	errStoreUnsafe = errors.New("resolverfiles: unsafe folder or file")
	errStoreIO     = errors.New("resolverfiles: store operation failed")
)

// Store manages macOS /etc/resolver zone files and their backup record in the
// agent state directory (ADR-223).
type Store struct {
	zoneDir  string
	stateDir string
	ownerUID uint32
}

// NewStore returns a Store using /private/etc/resolver, stateDir, and root ownership.
func NewStore(stateDir string) *Store {
	return &Store{
		zoneDir:  defaultZoneDir,
		stateDir: stateDir,
		ownerUID: 0,
	}
}

// Apply reconciles the zone folder with zones and records ownership durably
// before creating or removing any file. When nothing differs it writes nothing.
func (s *Store) Apply(zones []string) error {
	want, rendered, err := normalizeZones(zones)
	if err != nil {
		return err
	}
	if !validAbsPath(s.stateDir) || !validAbsPath(s.zoneDir) {
		return errStoreUnsafe
	}

	recorded, err := s.readState()
	if err != nil {
		return err
	}

	zoneDirFD, err := openDirNoFollow(s.zoneDir, false, zoneDirMode, s.ownerUID, false)
	if errors.Is(err, unix.ENOENT) {
		if len(want) == 0 && recorded == nil {
			return nil
		}
		if len(want) > 0 {
			zoneDirFD, err = openDirNoFollow(s.zoneDir, true, zoneDirMode, s.ownerUID, false)
			if err != nil {
				return errStoreUnsafe
			}
		}
	} else if err != nil {
		return errStoreUnsafe
	}
	if zoneDirFD >= 0 {
		defer func() { _ = unix.Close(zoneDirFD) }()
	}

	names := unionNames(want, recorded)
	var (
		present map[string][]byte
		foreign map[string]bool
	)
	if zoneDirFD >= 0 {
		present, foreign = readEntriesAt(zoneDirFD, names, s.ownerUID)
	}

	plan, err := Plan(want, recorded, present)
	if err != nil {
		return err
	}
	if hasWantedConflict(want, plan.Conflicts, foreign) {
		return ErrConflict
	}

	finalEntries := buildEntries(want, rendered)
	if len(plan.Write) == 0 && len(plan.Delete) == 0 && entriesEqual(recorded, finalEntries) {
		return nil
	}

	stateDirFD, err := openDirNoFollow(s.stateDir, true, stateDirMode, s.ownerUID, true)
	if err != nil {
		return errStoreUnsafe
	}
	defer func() { _ = unix.Close(stateDirFD) }()

	// Persist old and new entries together first so a crash never leaves a zone
	// file that dns-backup.state does not name.
	combined := combineEntries(recorded, finalEntries)
	deletedBeforeState := false
	if len(combined) > MaxZones {
		// Replacing a full set cannot fit both old and new in MaxZones at once.
		// Delete obsolete recorded entries first while they are still recorded.
		if err := deleteZonesAt(zoneDirFD, plan.Delete, foreign); err != nil {
			return err
		}
		deletedBeforeState = true
		combined = combineKeptEntries(recorded, want, finalEntries)
	}
	combinedData, err := EncodeState(combined)
	if err != nil {
		return err
	}
	if err := writeStateAtomicAt(stateDirFD, combinedData, s.ownerUID); err != nil {
		return err
	}

	if !deletedBeforeState && len(plan.Delete) > 0 {
		if err := deleteZonesAt(zoneDirFD, plan.Delete, foreign); err != nil {
			return err
		}
	}

	var added []string
	for _, z := range plan.Write {
		_, existed := present[z]
		if err := writeZoneAt(zoneDirFD, z, rendered, s.ownerUID, !existed); err != nil {
			rollbackZonesAt(zoneDirFD, added)
			return err
		}
		if !existed {
			added = append(added, z)
		}
	}

	if !entriesEqual(combined, finalEntries) {
		finalData, err := EncodeState(finalEntries)
		if err != nil {
			return err
		}
		if err := writeStateAtomicAt(stateDirFD, finalData, s.ownerUID); err != nil {
			return err
		}
	}
	return nil
}

// Restore removes recorded files that still belong to the agent plus leftover
// temporary files, leaving foreign or edited files untouched.
func (s *Store) Restore() (removed bool, err error) {
	if !validAbsPath(s.stateDir) || !validAbsPath(s.zoneDir) {
		return false, errStoreUnsafe
	}

	stateDirFD, err := openDirNoFollow(s.stateDir, false, stateDirMode, s.ownerUID, true)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, errStoreUnsafe
	}
	defer func() { _ = unix.Close(stateDirFD) }()

	recorded, exists, err := readStateAt(stateDirFD, s.ownerUID)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}

	zoneDirFD, err := openDirNoFollow(s.zoneDir, false, zoneDirMode, s.ownerUID, false)
	if errors.Is(err, unix.ENOENT) {
		if err := removeStateAt(stateDirFD); err != nil {
			return false, err
		}
		return false, nil
	}
	if err != nil {
		return false, errStoreUnsafe
	}
	defer func() { _ = unix.Close(zoneDirFD) }()

	names := unionNames(nil, recorded)
	present, foreign := readEntriesAt(zoneDirFD, names, s.ownerUID)

	plan, err := Plan(nil, recorded, present)
	if err != nil {
		return false, err
	}

	modified := len(plan.Conflicts) > 0
	for _, z := range names {
		if foreign[z] {
			modified = true
		}
	}

	var keep []Entry
	recMap := make(map[string]Entry, len(recorded))
	for _, e := range recorded {
		recMap[e.Zone] = e
	}
	deleteFailed := false
	for _, z := range plan.Delete {
		if foreign[z] {
			continue
		}
		if err := unix.Unlinkat(zoneDirFD, z, 0); err == nil {
			removed = true
		} else if !errors.Is(err, unix.ENOENT) {
			deleteFailed = true
			keep = append(keep, recMap[z])
		}
	}

	tempRemoved, tempErr := cleanTempsAt(zoneDirFD, s.ownerUID)
	if tempRemoved {
		removed = true
	}
	if removed {
		if err := posixfs.Sync(zoneDirFD); err != nil {
			return removed, errStoreIO
		}
	}
	if deleteFailed {
		if data, encErr := EncodeState(keep); encErr == nil {
			_ = writeStateAtomicAt(stateDirFD, data, s.ownerUID)
		}
		return removed, errStoreIO
	}
	if tempErr != nil {
		return removed, tempErr
	}

	if err := removeStateAt(stateDirFD); err != nil {
		return removed, err
	}
	if modified {
		return removed, ErrModified
	}
	return removed, nil
}

// Intact reports whether the recorded state and zone folder match zones with
// exact agent-owned content.
func (s *Store) Intact(zones []string) (bool, error) {
	want, rendered, err := normalizeZones(zones)
	if err != nil {
		return false, err
	}
	if !validAbsPath(s.stateDir) || !validAbsPath(s.zoneDir) {
		return false, errStoreUnsafe
	}

	recorded, err := s.readState()
	if err != nil {
		return false, err
	}
	if recorded == nil {
		return len(want) == 0, nil
	}

	zoneDirFD, err := openDirNoFollow(s.zoneDir, false, zoneDirMode, s.ownerUID, false)
	if errors.Is(err, unix.ENOENT) {
		return len(want) == 0 && len(recorded) == 0, nil
	}
	if err != nil {
		return false, errStoreUnsafe
	}
	defer func() { _ = unix.Close(zoneDirFD) }()

	present, foreign := readEntriesAt(zoneDirFD, unionNames(want, recorded), s.ownerUID)
	if len(foreign) > 0 {
		return false, nil
	}

	plan, err := Plan(want, recorded, present)
	if err != nil {
		return false, err
	}
	if len(plan.Write) != 0 || len(plan.Delete) != 0 || len(plan.Conflicts) != 0 {
		return false, nil
	}
	return entriesEqual(recorded, buildEntries(want, rendered)), nil
}

func (s *Store) readState() ([]Entry, error) {
	stateDirFD, err := openDirNoFollow(s.stateDir, false, stateDirMode, s.ownerUID, true)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, errStoreUnsafe
	}
	defer func() { _ = unix.Close(stateDirFD) }()
	entries, exists, err := readStateAt(stateDirFD, s.ownerUID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	return entries, nil
}

func readStateAt(dirFD int, ownerUID uint32) ([]Entry, bool, error) {
	fd, err := unix.Openat(dirFD, StateFileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, errStoreUnsafe
	}
	f := os.NewFile(uintptr(fd), "")
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil, true, errStoreUnsafe
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || uint32(st.Mode)&0o7777 != stateFileMode || st.Uid != ownerUID || st.Nlink != 1 {
		return nil, true, errStoreUnsafe
	}
	if st.Size <= 0 || st.Size > MaxStateBytes {
		return nil, true, ErrInvalidState
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxStateBytes+1))
	if err != nil || len(data) > MaxStateBytes || int64(len(data)) != st.Size {
		return nil, true, ErrInvalidState
	}
	entries, err := DecodeState(data)
	if err != nil {
		return nil, true, err
	}
	return entries, true, nil
}

func writeStateAtomicAt(dirFD int, data []byte, ownerUID uint32) error {
	if len(data) == 0 || len(data) > MaxStateBytes {
		return ErrInvalidState
	}
	tempName, fd, err := createTempAt(dirFD, stateTmpPrefix, stateTmpSuffix, stateFileMode)
	if err != nil {
		return err
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(dirFD, tempName, 0)
		}
	}()
	if err := writeSyncCloseTemp(fd, data, stateFileMode, ownerUID); err != nil {
		return err
	}
	if err := unix.Renameat(dirFD, tempName, dirFD, StateFileName); err != nil {
		return errStoreIO
	}
	removeTemp = false
	if err := posixfs.Sync(dirFD); err != nil {
		return errStoreIO
	}
	return nil
}

func removeStateAt(dirFD int) error {
	if err := unix.Unlinkat(dirFD, StateFileName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return errStoreIO
	}
	if err := posixfs.Sync(dirFD); err != nil {
		return errStoreIO
	}
	return nil
}

func readEntriesAt(dirFD int, names []string, ownerUID uint32) (map[string][]byte, map[string]bool) {
	present := make(map[string][]byte, len(names))
	foreign := make(map[string]bool)
	for _, name := range names {
		data, exists, isForeign := readEntryAt(dirFD, name, ownerUID)
		if !exists {
			continue
		}
		if isForeign {
			present[name] = nil
			foreign[name] = true
			continue
		}
		present[name] = data
	}
	return present, foreign
}

func readEntryAt(dirFD int, name string, ownerUID uint32) (data []byte, exists bool, foreign bool) {
	// Nonblocking open lets fstat reject FIFOs without waiting for a writer (AB-20).
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, false
	}
	if err != nil {
		return nil, true, true
	}
	f := os.NewFile(uintptr(fd), "")
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil, true, true
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || st.Uid != ownerUID || st.Size < 0 || st.Size > maxZoneBytes {
		return nil, true, true
	}
	data, err = io.ReadAll(io.LimitReader(f, maxZoneBytes+1))
	if err != nil || len(data) > maxZoneBytes || int64(len(data)) != st.Size {
		return nil, true, true
	}
	return data, true, false
}

func writeZoneAt(dirFD int, name string, content []byte, ownerUID uint32, noReplace bool) error {
	tempName, fd, err := createTempAt(dirFD, tempPrefix, "", zoneFileMode)
	if err != nil {
		return err
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(dirFD, tempName, 0)
		}
	}()
	if err := writeSyncCloseTemp(fd, content, zoneFileMode, ownerUID); err != nil {
		return err
	}
	var renameErr error
	if noReplace {
		renameErr = posixfs.RenameNoReplace(dirFD, tempName, name)
	} else {
		renameErr = unix.Renameat(dirFD, tempName, dirFD, name)
	}
	if renameErr != nil {
		if noReplace && errors.Is(renameErr, unix.EEXIST) {
			return ErrConflict
		}
		return errStoreIO
	}
	removeTemp = false
	if err := posixfs.Sync(dirFD); err != nil {
		return errStoreIO
	}
	return nil
}

func deleteZonesAt(dirFD int, zones []string, foreign map[string]bool) error {
	removed := false
	for _, z := range zones {
		if foreign[z] {
			continue
		}
		if err := unix.Unlinkat(dirFD, z, 0); err == nil {
			removed = true
		} else if !errors.Is(err, unix.ENOENT) {
			if removed {
				_ = posixfs.Sync(dirFD)
			}
			return errStoreIO
		}
	}
	if removed {
		if err := posixfs.Sync(dirFD); err != nil {
			return errStoreIO
		}
	}
	return nil
}

func rollbackZonesAt(dirFD int, added []string) {
	if len(added) == 0 {
		return
	}
	for _, z := range added {
		_ = unix.Unlinkat(dirFD, z, 0)
	}
	_ = posixfs.Sync(dirFD)
}

func cleanTempsAt(dirFD int, ownerUID uint32) (bool, error) {
	// A fresh descriptor keeps the directory read offset separate from dirFD.
	fd, err := unix.Openat(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, errStoreIO
	}
	f := os.NewFile(uintptr(fd), "")
	defer func() { _ = f.Close() }()

	names, err := f.Readdirnames(maxDirEntries + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(names) > maxDirEntries {
		return false, errStoreIO
	}
	removed := false
	for _, name := range names {
		if !strings.HasPrefix(name, tempPrefix) {
			continue
		}
		if !isRemovableTempAt(dirFD, name, ownerUID) {
			continue
		}
		if err := unix.Unlinkat(dirFD, name, 0); err == nil {
			removed = true
		}
	}
	return removed, nil
}

func isRemovableTempAt(dirFD int, name string, ownerUID uint32) bool {
	data, exists, foreign := readEntryAt(dirFD, name, ownerUID)
	if !exists || foreign {
		return false
	}
	return len(data) == 0 || Owned(data)
}

func createTempAt(dirFD int, prefix, suffix string, perm uint32) (string, int, error) {
	for range maxTempTries {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", -1, errStoreIO
		}
		name := prefix + hex.EncodeToString(raw[:]) + suffix
		fd, err := unix.Openat(dirFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
		if err == nil {
			return name, fd, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", -1, errStoreIO
		}
	}
	return "", -1, errStoreIO
}

func writeSyncCloseTemp(fd int, data []byte, perm, ownerUID uint32) error {
	// Fchmod enforces the requested mode even under a restrictive umask such as 077.
	if err := unix.Fchmod(fd, perm); err != nil {
		_ = unix.Close(fd)
		return errStoreIO
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		_ = unix.Close(fd)
		return errStoreUnsafe
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || uint32(st.Mode)&0o7777 != perm || st.Uid != ownerUID || st.Nlink != 1 || st.Size != 0 {
		_ = unix.Close(fd)
		return errStoreUnsafe
	}
	f := os.NewFile(uintptr(fd), "")
	if n, err := f.Write(data); err != nil || n != len(data) {
		_ = f.Close()
		return errStoreIO
	}
	if err := posixfs.SyncFile(f); err != nil {
		_ = f.Close()
		return errStoreIO
	}
	if err := f.Close(); err != nil {
		return errStoreIO
	}
	return nil
}

func openDirNoFollow(path string, createLast bool, createMode, ownerUID uint32, exactMode bool) (int, error) {
	if !validAbsPath(path) {
		return -1, errStoreUnsafe
	}
	clean := filepath.Clean(path)
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		created := false
		if errors.Is(openErr, unix.ENOENT) && i == len(parts)-1 && createLast {
			mkErr := unix.Mkdirat(fd, part, createMode)
			if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				_ = unix.Close(fd)
				return -1, mkErr
			}
			created = mkErr == nil
			if created {
				if err := posixfs.Sync(fd); err != nil {
					_ = unix.Close(fd)
					return -1, err
				}
			}
			next, openErr = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if openErr != nil {
			_ = unix.Close(fd)
			return -1, openErr
		}
		if created {
			var cst unix.Stat_t
			if unix.Fstat(next, &cst) != nil || uint32(cst.Mode)&unix.S_IFMT != unix.S_IFDIR || cst.Uid != ownerUID {
				_ = unix.Close(next)
				_ = unix.Close(fd)
				return -1, errStoreUnsafe
			}
			if err := unix.Fchmod(next, createMode); err != nil {
				_ = unix.Close(next)
				_ = unix.Close(fd)
				return -1, errStoreIO
			}
		}
		_ = unix.Close(fd)
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		_ = unix.Close(fd)
		return -1, errStoreUnsafe
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR || st.Uid != ownerUID {
		_ = unix.Close(fd)
		return -1, errStoreUnsafe
	}
	if exactMode {
		if uint32(st.Mode)&0o7777 != createMode {
			_ = unix.Close(fd)
			return -1, errStoreUnsafe
		}
	} else if uint32(st.Mode)&0o022 != 0 {
		_ = unix.Close(fd)
		return -1, errStoreUnsafe
	}
	return fd, nil
}

func validAbsPath(p string) bool {
	if p == "" || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
		return false
	}
	return filepath.Clean(p) != "/"
}

func normalizeZones(zones []string) ([]string, []byte, error) {
	if len(zones) == 0 {
		return nil, nil, nil
	}
	var content []byte
	seen := make(map[string]struct{}, len(zones))
	out := make([]string, 0, len(zones))
	for _, z := range zones {
		_, c, err := Render(z)
		if err != nil {
			return nil, nil, err
		}
		if content == nil {
			content = c
		}
		if _, dup := seen[z]; dup {
			continue
		}
		seen[z] = struct{}{}
		out = append(out, z)
	}
	if len(out) > MaxZones {
		return nil, nil, ErrInvalidState
	}
	slices.Sort(out)
	return out, content, nil
}

func unionNames(want []string, recorded []Entry) []string {
	seen := make(map[string]struct{}, len(want)+len(recorded))
	out := make([]string, 0, len(want)+len(recorded))
	for _, z := range want {
		if _, dup := seen[z]; !dup {
			seen[z] = struct{}{}
			out = append(out, z)
		}
	}
	for _, e := range recorded {
		if _, dup := seen[e.Zone]; !dup {
			seen[e.Zone] = struct{}{}
			out = append(out, e.Zone)
		}
	}
	slices.Sort(out)
	return out
}

func hasWantedConflict(want, conflicts []string, foreign map[string]bool) bool {
	for _, z := range want {
		if foreign[z] || slices.Contains(conflicts, z) {
			return true
		}
	}
	return false
}

func buildEntries(want []string, content []byte) []Entry {
	if len(want) == 0 {
		return []Entry{}
	}
	sum := Hash(content)
	out := make([]Entry, len(want))
	for i, z := range want {
		out[i] = Entry{Zone: z, SHA256: sum}
	}
	return out
}

func combineEntries(recorded, next []Entry) []Entry {
	byZone := make(map[string]Entry, len(recorded)+len(next))
	for _, e := range next {
		byZone[e.Zone] = e
	}
	// Keep existing recorded hashes until replacement finishes so a crash before
	// rename still recognizes the prior version as ours.
	for _, e := range recorded {
		byZone[e.Zone] = e
	}
	out := make([]Entry, 0, len(byZone))
	for _, e := range byZone {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Zone, b.Zone) })
	return out
}

func combineKeptEntries(recorded []Entry, want []string, next []Entry) []Entry {
	wantSet := make(map[string]struct{}, len(want))
	for _, z := range want {
		wantSet[z] = struct{}{}
	}
	byZone := make(map[string]Entry, len(next))
	for _, e := range next {
		byZone[e.Zone] = e
	}
	for _, e := range recorded {
		if _, keep := wantSet[e.Zone]; keep {
			byZone[e.Zone] = e
		}
	}
	out := make([]Entry, 0, len(byZone))
	for _, e := range byZone {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Zone, b.Zone) })
	return out
}

func entriesEqual(a, b []Entry) bool {
	if len(a) != len(b) {
		return false
	}
	return slices.Equal(a, b)
}
