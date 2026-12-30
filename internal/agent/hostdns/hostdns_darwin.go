//go:build darwin

package hostdns

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/zed378/zedhub/internal/agent/resolverfiles"
	"golang.org/x/sys/unix"
)

const (
	defaultResolvConfPath = "/private/etc/resolv.conf"
	maxResolvConfBytes    = 64 << 10
	maxPreviousResolvers  = 8
)

var (
	// darwinListen matches the fixed address and port rendered by resolverfiles (ADR-223).
	darwinListen = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 5553)

	errInvalidConfig = errors.New("host dns configuration invalid")
	errReadFailed    = errors.New("host dns read failed")
	errWriteFailed   = errors.New("host dns write failed")
	errRestoreFailed = errors.New("host dns restore failed")
)

type zoneStore interface {
	Apply(zones []string) error
	Restore() (bool, error)
	Intact(zones []string) (bool, error)
}

// Manager integrates the agent's local DNS listener with macOS /etc/resolver
// zone files (ADR-223). mDNSResponder watches the folder directly, so no
// subprocess or signal is used.
type Manager struct {
	mu   sync.Mutex
	opts Options

	store      zoneStore
	resolvPath string

	active   bool
	cfg      Config
	zones    []string
	previous []netip.AddrPort
}

// New constructs a macOS host DNS manager without touching the host.
func New(opts Options) *Manager {
	if opts.Mode == "" {
		opts.Mode = ModeAuto
	}
	var store zoneStore
	if opts.StateDir != "" {
		store = resolverfiles.NewStore(opts.StateDir)
	}
	return &Manager{
		opts:       opts,
		store:      store,
		resolvPath: defaultResolvConfPath,
	}
}

// Apply writes the zone files for cfg idempotently.
func (m *Manager) Apply(ctx context.Context, cfg Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if m.opts.Mode != ModeAuto {
		return ErrUnavailable
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if cfg.Listen != darwinListen {
		return ErrUnavailable
	}
	zones := normalizeDomains(cfg.Domains)
	if len(zones) == 0 || len(zones) > resolverfiles.MaxZones || slices.Contains(zones, ".") {
		return ErrUnavailable
	}
	slices.Sort(zones)
	if m.store == nil {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.store.Apply(zones); err != nil {
		switch {
		case errors.Is(err, resolverfiles.ErrConflict):
			return ErrUnavailable
		case errors.Is(err, resolverfiles.ErrInvalidZone):
			return errInvalidConfig
		default:
			return errWriteFailed
		}
	}

	m.active = true
	m.cfg = Config{
		Interface: cfg.Interface,
		Listen:    cfg.Listen,
		Domains:   slices.Clone(zones),
	}
	m.zones = zones
	prev, err := m.readResolvers()
	if err == nil {
		m.previous = prev
	}
	return nil
}

// Restore removes managed zone files, including those left by a crashed process.
func (m *Manager) Restore(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if m.store == nil {
		m.clearActive()
		return nil
	}
	_, err := m.store.Restore()
	if errors.Is(err, resolverfiles.ErrModified) {
		m.clearActive()
		return ErrModified
	}
	if err != nil {
		return errRestoreFailed
	}
	m.clearActive()
	return nil
}

// Previous returns a copy of the host's resolvers recorded at the last Apply or
// Refresh (at most 8, port 53).
func (m *Manager) Previous() []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.previous) == 0 {
		return nil
	}
	return slices.Clone(m.previous)
}

// Upstreams reads the host's current default resolvers without updating Previous.
func (m *Manager) Upstreams() []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, err := m.readResolvers()
	if err != nil {
		return nil
	}
	return prev
}

// Refresh re-reads /private/etc/resolv.conf and returns ErrModified when the
// active zone files are no longer intact.
func (m *Manager) Refresh() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	prev, readErr := m.readResolvers()
	if readErr == nil {
		m.previous = prev
	}
	if m.active {
		if m.store == nil {
			return ErrModified
		}
		ok, err := m.store.Intact(m.zones)
		if err != nil || !ok {
			return ErrModified
		}
	}
	if readErr != nil {
		return errReadFailed
	}
	return nil
}

func (m *Manager) clearActive() {
	m.active = false
	m.cfg = Config{}
	m.zones = nil
}

func (m *Manager) readResolvers() ([]netip.AddrPort, error) {
	data, err := readResolvConf(m.resolvPath)
	if err != nil || len(data) == 0 {
		return nil, err
	}
	return parseResolvers(data), nil
}

func readResolvConf(path string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return nil, errReadFailed
	}
	// macOS links /private/etc/resolv.conf into /private/var/run, so follow
	// symlinks here, but keep O_NONBLOCK and check S_IFREG on the descriptor.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, errReadFailed
	}
	f := os.NewFile(uintptr(fd), "")
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errReadFailed
	}
	if st.Size < 0 || st.Size > maxResolvConfBytes {
		return nil, errReadFailed
	}
	data, err := io.ReadAll(io.LimitReader(f, maxResolvConfBytes+1))
	if err != nil || len(data) > maxResolvConfBytes || int64(len(data)) != st.Size {
		return nil, errReadFailed
	}
	return data, nil
}

func parseResolvers(data []byte) []netip.AddrPort {
	var out []netip.AddrPort
	seen := make(map[netip.AddrPort]struct{}, maxPreviousResolvers)
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		if addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
			continue
		}
		if addr.Zone() != "" {
			if !addr.Is6() || !addr.IsLinkLocalUnicast() {
				continue
			}
		} else if addr.Is6() && addr.IsLinkLocalUnicast() {
			continue
		}
		ap := netip.AddrPortFrom(addr, 53)
		if _, dup := seen[ap]; dup {
			continue
		}
		seen[ap] = struct{}{}
		out = append(out, ap)
		if len(out) == maxPreviousResolvers {
			break
		}
	}
	return out
}
