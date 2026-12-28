package store

import (
	"fmt"

	"github.com/zed378/zedhub/internal/dnsconf"
)

// Audit actions and netmap changes of internal DNS (P3-09, ADR-209).
const (
	AuditActionDNSSettingsUpdate = "dns.settings.update"
	AuditActionNetworkDNSUpdate  = "network.dns.update"

	ChangeKindDNS         = "network.dns"
	ChangeKindNodeRenamed = "node.renamed"
)

// Refusals of a DNS configuration. Each one also is its general error.
var (
	// ErrNotDNSLabel means that the network needs a name that is a DNS label.
	ErrNotDNSLabel      = fmt.Errorf("%w: the network name is not a DNS label", ErrConflict)
	ErrDNSRouteOverlap  = fmt.Errorf("%w: %w", ErrConflict, dnsconf.ErrRouteConflict)
	ErrDNSRouteInvalid  = fmt.Errorf("%w: %w", ErrInvalidInput, dnsconf.ErrInvalidRoute)
	ErrDNSTooManyRoutes = fmt.Errorf("%w: %w", ErrInvalidInput, dnsconf.ErrTooManyRoutes)
)

// DNSSettings holds the one base domain of the installation.
type DNSSettings struct {
	BaseDomain string
	UpdatedAt  int64
}

// Tag leaves out the change time.
func (d DNSSettings) Tag() Tag { return tagOf("dns-settings", d.BaseDomain) }

// NetworkDNS is the internal DNS of one network. It is off until somebody turns it on.
type NetworkDNS struct {
	NetworkID   ID
	NetworkName string
	BaseDomain  string
	Enabled     bool
	SplitRoutes []dnsconf.Route
	// UpdatedAt is 0 until the first change.
	UpdatedAt int64
}

// Tag covers what an administrator sets here, not the names that come from elsewhere.
func (d NetworkDNS) Tag() Tag {
	return tagOf("network-dns", struct {
		NetworkID   ID
		Enabled     bool
		SplitRoutes []dnsconf.Route
	}{d.NetworkID, d.Enabled, append([]dnsconf.Route{}, d.SplitRoutes...)})
}

// UpdateDNSSettingsParams changes the base domain of the installation. It fails
// with dnsconf.ErrRouteConflict when a split route of a network overlaps it.
type UpdateDNSSettingsParams struct {
	BaseDomain string
	NowUnix    int64
	Audit      AuditInput
}

// PutNetworkDNSParams replaces the DNS configuration of a network. The routes may
// come in any order and with servers without a port.
type PutNetworkDNSParams struct {
	NetworkID   ID
	Enabled     bool
	SplitRoutes []dnsconf.Route
	NowUnix     int64
	Audit       AuditInput
}
