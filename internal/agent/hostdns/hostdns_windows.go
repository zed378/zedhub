//go:build windows

package hostdns

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	nrptRuleID            = "{8D6D2B1F-6A35-4C0E-9B5B-2E5B5F0A7C41}"
	defaultNRPTBasePath   = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	defaultNRPTRulePath   = defaultNRPTBasePath + `\` + nrptRuleID
	defaultNRPTPolicyPath = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

	nrptValueVersion           = "Version"
	nrptValueName              = "Name"
	nrptValueGenericDNSServers = "GenericDNSServers"
	nrptValueConfigOptions     = "ConfigOptions"
	nrptVersion                = 2
	nrptConfigOptions          = 8
	nrptValueCount             = 4
	maxNRPTDomains             = 50

	maxPreviousResolvers   = 8
	initialAdapterBufBytes = 15 << 10
	maxAdapterBufBytes     = 1 << 20
	maxAdapterBufTries     = 4
)

var (
	// errInvalidConfig is declared here as well as in hostdns_linux.go because
	// hostdns_linux.go is outside this change.
	errInvalidConfig = errors.New("host dns configuration invalid")
	errReadFailed    = errors.New("host dns read failed")
	errWriteFailed   = errors.New("host dns write failed")
	errRestoreFailed = errors.New("host dns restore failed")
	errNotifyFailed  = errors.New("host dns notify failed")

	siteLocalIPv6 = netip.MustParsePrefix("fec0::/10")

	dnsAPI                 = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushResolverCache = dnsAPI.NewProc("DnsFlushResolverCache")
)

type nrptRule struct {
	server string
	names  []string
}

type adapterDNS struct {
	name       string
	ifIndex    uint32
	ipv4Metric uint32
	ipv6Metric uint32
	operUp     bool
	loopback   bool
	servers    []netip.Addr
}

// Manager integrates the agent's local DNS listener with the Windows Name
// Resolution Policy Table (ADR-218).
type Manager struct {
	mu   sync.Mutex
	opts Options

	root         registry.Key
	rulePath     string
	policyPath   string
	readAdapters func() ([]adapterDNS, error)
	notify       func() error

	active   bool
	cfg      Config
	rule     nrptRule
	previous []netip.AddrPort
}

// New constructs a Windows host DNS manager without touching the host.
func New(opts Options) *Manager {
	if opts.Mode == "" {
		opts.Mode = ModeAuto
	}
	return &Manager{
		opts:         opts,
		root:         registry.LOCAL_MACHINE,
		rulePath:     defaultNRPTRulePath,
		policyPath:   defaultNRPTPolicyPath,
		readAdapters: defaultReadAdapters,
		notify:       defaultNotify,
	}
}

// Apply installs or updates the agent's NRPT rule idempotently.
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
	// NRPT cannot specify a port, so anything other than 53 cannot work.
	if cfg.Listen.Port() != 53 {
		return ErrUnavailable
	}
	domains := normalizeDomains(cfg.Domains)
	if len(domains) == 0 || len(domains) > maxNRPTDomains {
		return ErrUnavailable
	}
	managed, err := m.orgPolicyActive()
	if err != nil || managed {
		return ErrUnavailable
	}

	normalized := Config{
		Interface: cfg.Interface,
		Listen:    netip.AddrPortFrom(cfg.Listen.Addr().Unmap(), cfg.Listen.Port()),
		Domains:   domains,
	}
	want := nrptRule{
		server: normalized.Listen.Addr().String(),
		names:  nrptDomains(domains),
	}

	cur, exists, valid, readErr := m.readRule()
	if readErr == nil && exists && valid && ruleEqual(cur, want) {
		m.active = true
		m.cfg = normalized
		m.rule = want
		m.previous = m.readUpstreams(normalized.Interface, normalized.Listen)
		return nil
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	// Remove any previous rule first so a crash mid-write never leaves a stale
	// rule matching more names than intended.
	if _, err := m.deleteRule(); err != nil {
		m.clearActive()
		return errWriteFailed
	}
	if err := m.writeRule(want); err != nil {
		_, _ = m.deleteRule()
		m.clearActive()
		return errWriteFailed
	}
	got, gotExists, gotValid, gotErr := m.readRule()
	if gotErr != nil || !gotExists || !gotValid || !ruleEqual(got, want) {
		_, _ = m.deleteRule()
		m.clearActive()
		return errWriteFailed
	}

	m.active = true
	m.cfg = normalized
	m.rule = want
	m.previous = m.readUpstreams(normalized.Interface, normalized.Listen)
	if m.notify != nil {
		// DNS client also re-reads the table on its own, so notification failure is not fatal.
		_ = m.notify()
	}
	return nil
}

// Restore deletes only the agent's own NRPT rule, including one left by an
// earlier crashed process. A missing key is not an error.
func (m *Manager) Restore(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	deleted, err := m.deleteRule()
	if err != nil {
		return errRestoreFailed
	}
	m.clearActive()
	if deleted && m.notify != nil {
		_ = m.notify()
	}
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

// Upstreams reads the host's current resolvers without updating Previous.
func (m *Manager) Upstreams() []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.readUpstreams(m.cfg.Interface, m.cfg.Listen)
}

// Refresh re-reads adapter resolvers and returns ErrModified if the agent's
// active NRPT rule was removed or changed externally.
func (m *Manager) Refresh() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var readErr error
	if m.readAdapters != nil {
		var adapters []adapterDNS
		adapters, readErr = m.readAdapters()
		if readErr == nil {
			m.previous = filterResolvers(adapters, m.cfg.Interface, m.cfg.Listen)
		}
	}
	if m.active {
		cur, exists, valid, err := m.readRule()
		if err != nil || !exists || !valid || !ruleEqual(cur, m.rule) {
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
	m.rule = nrptRule{}
}

func (m *Manager) orgPolicyActive() (bool, error) {
	k, err := registry.OpenKey(m.root, m.policyPath, registry.QUERY_VALUE)
	if isKeyNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	defer func() { _ = k.Close() }()
	ki, err := k.Stat()
	if err != nil {
		return false, ErrUnavailable
	}
	return ki.SubKeyCount > 0, nil
}

func (m *Manager) readRule() (nrptRule, bool, bool, error) {
	k, err := registry.OpenKey(m.root, m.rulePath, registry.QUERY_VALUE)
	if isKeyNotExist(err) {
		return nrptRule{}, false, false, nil
	}
	if err != nil {
		return nrptRule{}, true, false, errReadFailed
	}
	defer func() { _ = k.Close() }()

	ki, err := k.Stat()
	if err != nil {
		return nrptRule{}, true, false, errReadFailed
	}
	if ki.SubKeyCount != 0 || ki.ValueCount != nrptValueCount {
		return nrptRule{}, true, false, nil
	}
	ver, verType, err := k.GetIntegerValue(nrptValueVersion)
	if err != nil || verType != registry.DWORD || ver != nrptVersion {
		return nrptRule{}, true, false, nil
	}
	opts, optsType, err := k.GetIntegerValue(nrptValueConfigOptions)
	if err != nil || optsType != registry.DWORD || opts != nrptConfigOptions {
		return nrptRule{}, true, false, nil
	}
	server, srvType, err := k.GetStringValue(nrptValueGenericDNSServers)
	if err != nil || srvType != registry.SZ {
		return nrptRule{}, true, false, nil
	}
	names, namesType, err := k.GetStringsValue(nrptValueName)
	if err != nil || namesType != registry.MULTI_SZ {
		return nrptRule{}, true, false, nil
	}
	return nrptRule{server: server, names: names}, true, true, nil
}

func (m *Manager) writeRule(rule nrptRule) error {
	k, _, err := registry.CreateKey(m.root, m.rulePath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return errWriteFailed
	}
	// Write Name last so an incomplete rule has no matching domain list.
	if err := k.SetStringValue(nrptValueGenericDNSServers, rule.server); err != nil {
		_ = k.Close()
		return errWriteFailed
	}
	if err := k.SetDWordValue(nrptValueConfigOptions, nrptConfigOptions); err != nil {
		_ = k.Close()
		return errWriteFailed
	}
	if err := k.SetDWordValue(nrptValueVersion, nrptVersion); err != nil {
		_ = k.Close()
		return errWriteFailed
	}
	if err := k.SetStringsValue(nrptValueName, rule.names); err != nil {
		_ = k.Close()
		return errWriteFailed
	}
	if err := k.Close(); err != nil {
		return errWriteFailed
	}
	return nil
}

func (m *Manager) deleteRule() (bool, error) {
	err := registry.DeleteKey(m.root, m.rulePath)
	if isKeyNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, errRestoreFailed
	}
	return true, nil
}

func (m *Manager) readUpstreams(overlay string, own netip.AddrPort) []netip.AddrPort {
	if m.readAdapters == nil {
		return nil
	}
	adapters, err := m.readAdapters()
	if err != nil {
		return nil
	}
	return filterResolvers(adapters, overlay, own)
}

func isKeyNotExist(err error) bool {
	return errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func nrptDomains(domains []string) []string {
	out := make([]string, len(domains))
	for i, d := range domains {
		if d == "." {
			out[i] = "."
		} else {
			out[i] = "." + d
		}
	}
	slices.Sort(out)
	return out
}

func ruleEqual(a, b nrptRule) bool {
	return a.server == b.server && slices.Equal(a.names, b.names)
}

func defaultNotify() error {
	failed := false
	if scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT); err != nil {
		failed = true
	} else {
		defer func() { _ = windows.CloseServiceHandle(scm) }()
		name, err := windows.UTF16PtrFromString("Dnscache")
		if err != nil {
			failed = true
		} else if svc, err := windows.OpenService(scm, name, windows.SERVICE_PAUSE_CONTINUE); err != nil {
			failed = true
		} else {
			defer func() { _ = windows.CloseServiceHandle(svc) }()
			var status windows.SERVICE_STATUS
			if err := windows.ControlService(svc, windows.SERVICE_CONTROL_PARAMCHANGE, &status); err != nil {
				failed = true
			}
		}
	}
	if err := procFlushResolverCache.Find(); err != nil {
		return errNotifyFailed
	}
	r1, _, _ := procFlushResolverCache.Call()
	if r1 == 0 || failed {
		return errNotifyFailed
	}
	return nil
}

func defaultReadAdapters() ([]adapterDNS, error) {
	size := uint32(initialAdapterBufBytes)
	var buf []byte
	for range maxAdapterBufTries {
		if size == 0 || size > maxAdapterBufBytes {
			return nil, errReadFailed
		}
		buf = make([]byte, size)
		// #nosec G103 -- buffer is sized for GetAdaptersAddresses and capped at maxAdapterBufBytes.
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_UNICAST|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST,
			0,
			aa,
			&size,
		)
		if err == nil {
			return parseAdapterAddresses(aa), nil
		}
		if errors.Is(err, windows.ERROR_NO_DATA) {
			return nil, nil
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return nil, errReadFailed
		}
		if uint64(size) <= uint64(len(buf)) { // Windows asked for no more, so grow here.
			size *= 2
		}
	}
	return nil, errReadFailed
}

func parseAdapterAddresses(first *windows.IpAdapterAddresses) []adapterDNS {
	var out []adapterDNS
	for aa := first; aa != nil; aa = aa.Next {
		ifIndex := aa.Ipv6IfIndex
		if ifIndex == 0 {
			ifIndex = aa.IfIndex
		}
		var servers []netip.Addr
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			if addr, ok := sockaddrToAddr(dns.Address); ok {
				servers = append(servers, addr)
			}
		}
		out = append(out, adapterDNS{
			name:       windows.UTF16PtrToString(aa.FriendlyName),
			ifIndex:    ifIndex,
			ipv4Metric: aa.Ipv4Metric,
			ipv6Metric: aa.Ipv6Metric,
			operUp:     aa.OperStatus == windows.IfOperStatusUp,
			loopback:   aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
			servers:    servers,
		})
	}
	return out
}

func sockaddrToAddr(sa windows.SocketAddress) (netip.Addr, bool) {
	if sa.Sockaddr == nil || sa.SockaddrLength < int32(unsafe.Sizeof(sa.Sockaddr.Addr.Family)) {
		return netip.Addr{}, false
	}
	switch sa.Sockaddr.Addr.Family {
	case windows.AF_INET:
		if sa.SockaddrLength < int32(unsafe.Sizeof(windows.RawSockaddrInet4{})) {
			return netip.Addr{}, false
		}
		// #nosec G103 -- address family and length were checked above.
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa.Sockaddr))
		return netip.AddrFrom4(v4.Addr), true
	case windows.AF_INET6:
		if sa.SockaddrLength < int32(unsafe.Sizeof(windows.RawSockaddrInet6{})) {
			return netip.Addr{}, false
		}
		// #nosec G103 -- address family and length were checked above.
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(sa.Sockaddr))
		return netip.AddrFrom16(v6.Addr), true
	default:
		return netip.Addr{}, false
	}
}

type resolverCandidate struct {
	ap     netip.AddrPort
	metric uint32
}

func filterResolvers(adapters []adapterDNS, overlay string, own netip.AddrPort) []netip.AddrPort {
	var ownAddr netip.Addr
	hasOwn := own.IsValid()
	if hasOwn {
		ownAddr = own.Addr().Unmap()
	}

	var candidates []resolverCandidate
	for _, ad := range adapters {
		if !ad.operUp || ad.loopback {
			continue
		}
		if overlay != "" && strings.EqualFold(ad.name, overlay) {
			continue
		}
		for _, raw := range ad.servers {
			if !raw.IsValid() {
				continue
			}
			addr := raw.Unmap()
			if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() || siteLocalIPv6.Contains(addr) {
				continue
			}
			if hasOwn && addr == ownAddr {
				continue
			}
			metric := ad.ipv4Metric
			if addr.Is6() {
				metric = ad.ipv6Metric
			}
			if addr.Is6() && addr.IsLinkLocalUnicast() {
				if ad.ifIndex == 0 {
					continue
				}
				addr = addr.WithZone(strconv.FormatUint(uint64(ad.ifIndex), 10))
			} else {
				addr = addr.WithZone("")
			}
			candidates = append(candidates, resolverCandidate{
				ap:     netip.AddrPortFrom(addr, 53),
				metric: metric,
			})
		}
	}

	slices.SortStableFunc(candidates, func(a, b resolverCandidate) int {
		return cmp.Compare(a.metric, b.metric)
	})

	var out []netip.AddrPort
	seen := make(map[netip.AddrPort]struct{}, maxPreviousResolvers)
	for _, c := range candidates {
		if _, dup := seen[c.ap]; dup {
			continue
		}
		seen[c.ap] = struct{}{}
		out = append(out, c.ap)
		if len(out) == maxPreviousResolvers {
			break
		}
	}
	return out
}
