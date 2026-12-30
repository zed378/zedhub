package admin

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/dnsconf"
)

func printDNSUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin dns <get|set|get-base-domain|set-base-domain> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  get --network N              Show internal DNS settings for a network")
	_, _ = fmt.Fprintln(w, "  set --network N [flags]      Update internal DNS (--enable|--disable, --route domain=server[,server...], --clear-routes)")
	_, _ = fmt.Fprintln(w, "  get-base-domain              Show the installation DNS base domain")
	_, _ = fmt.Fprintln(w, "  set-base-domain --domain D   Set the installation DNS base domain")
}

// routeFlags collects repeatable --route flags while capping memory before normalization.
type routeFlags struct {
	values []string
	set    bool
}

func (r *routeFlags) String() string { return strings.Join(r.values, ";") }

func (r *routeFlags) Set(v string) error {
	r.set = true
	if len(r.values) <= dnsconf.MaxSplitRoutes {
		r.values = append(r.values, v)
	}
	return nil
}

func parseRouteFlag(raw string) (dnsconf.Route, error) {
	domain, rest, ok := strings.Cut(raw, "=")
	if !ok || domain == "" || rest == "" {
		return dnsconf.Route{}, dnsconf.ErrInvalidRoute
	}
	return dnsconf.Route{Domain: domain, Servers: strings.Split(rest, ",")}, nil
}

func sameDNSRoutes(a, b []dnsconf.Route) bool {
	return slices.EqualFunc(a, b, func(x, y dnsconf.Route) bool {
		return x.Domain == y.Domain && slices.Equal(x.Servers, y.Servers)
	})
}

func formatNetworkDomain(d *store.NetworkDNS) string {
	if dnsconf.ValidLabel(d.NetworkName) {
		return d.NetworkName + "." + d.BaseDomain
	}
	return "none"
}

func formatDNSUpdatedAt(unix int64) string {
	if unix == 0 {
		return "never"
	}
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

func formatSplitRoutes(routes []dnsconf.Route) string {
	if len(routes) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(routes))
	for _, r := range routes {
		parts = append(parts, r.Domain+"="+strings.Join(r.Servers, ","))
	}
	return strings.Join(parts, ";")
}

func printNetworkDNS(w io.Writer, d *store.NetworkDNS) {
	_, _ = fmt.Fprintf(w, "network_id=%s enabled=%t base_domain=%s network_domain=%s split_routes=%s updated_at=%s\n",
		d.NetworkID, d.Enabled, d.BaseDomain, formatNetworkDomain(d), formatSplitRoutes(d.SplitRoutes), formatDNSUpdatedAt(d.UpdatedAt))
}

func printDNSSettings(w io.Writer, d *store.DNSSettings) {
	_, _ = fmt.Fprintf(w, "base_domain=%s updated_at=%s\n", d.BaseDomain, formatDNSUpdatedAt(d.UpdatedAt))
}

func openDNSStore(ctx context.Context, dbPath, pepperPath string, guard HostGuard) (*sqlite.Store, error) {
	if pepperPath != "" {
		if _, err := guard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return nil, err
		}
	}
	return openExistingAdminStore(ctx, dbPath, guard)
}

func runAdminDNS(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printDNSUsage(stdout)
		return nil
	}
	switch args[0] {
	case "get":
		return runDNSGet(ctx, args[1:], stdout, opts)
	case "set":
		return runDNSSet(ctx, args[1:], stdout, opts)
	case "get-base-domain":
		return runDNSGetBaseDomain(ctx, args[1:], stdout, opts)
	case "set-base-domain":
		return runDNSSetBaseDomain(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown dns subcommand", cli.ErrInvalidFlag)
	}
}

func runDNSGet(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin dns get", flag.ContinueOnError)
	var cmd networkCommand
	if err := cmd.parse(fs, args, false, stdout); err != nil {
		return err
	}
	s, network, err := cmd.open(ctx, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	d, err := s.GetNetworkDNS(ctx, network)
	if err != nil {
		return err
	}
	printNetworkDNS(stdout, d)
	return nil
}

func runDNSSet(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin dns set", flag.ContinueOnError)
	var cmd networkCommand
	var enable, disable, clearRoutes bool
	var routes routeFlags
	fs.BoolVar(&enable, "enable", false, "Enable internal DNS for the network")
	fs.BoolVar(&disable, "disable", false, "Disable internal DNS for the network")
	fs.BoolVar(&clearRoutes, "clear-routes", false, "Clear all split DNS routes for the network")
	fs.Var(&routes, "route", "Split DNS route in domain=server[,server...] form (replaces the list; repeatable)")
	if err := cmd.parse(fs, args, false, stdout); err != nil {
		return err
	}
	visited := visitedFlags(fs)
	if (visited["enable"] && !enable) || (visited["disable"] && !disable) || (visited["clear-routes"] && !clearRoutes) {
		return fmt.Errorf("%w: boolean DNS flags cannot be set to false", store.ErrInvalidInput)
	}
	if enable && disable {
		return fmt.Errorf("%w: specify at most one of --enable or --disable", store.ErrInvalidInput)
	}
	if routes.set && clearRoutes {
		return fmt.Errorf("%w: specify at most one of --route or --clear-routes", store.ErrInvalidInput)
	}
	if !enable && !disable && !routes.set && !clearRoutes {
		return fmt.Errorf("%w: at least one change flag is required", store.ErrInvalidInput)
	}
	if len(routes.values) > dnsconf.MaxSplitRoutes {
		return dnsconf.ErrTooManyRoutes
	}
	var parsedRoutes []dnsconf.Route
	if routes.set {
		parsedRoutes = make([]dnsconf.Route, 0, len(routes.values))
		for _, raw := range routes.values {
			r, err := parseRouteFlag(raw)
			if err != nil {
				return err
			}
			parsedRoutes = append(parsedRoutes, r)
		}
	}

	s, network, err := cmd.open(ctx, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	d, err := s.GetNetworkDNS(ctx, network)
	if err != nil {
		return err
	}
	nextEnabled := d.Enabled
	if enable {
		nextEnabled = true
	} else if disable {
		nextEnabled = false
	}
	nextRoutes := d.SplitRoutes
	if clearRoutes {
		nextRoutes = []dnsconf.Route{}
	} else if routes.set {
		nextRoutes = parsedRoutes
	}
	nextRoutes, err = dnsconf.NormalizeRoutes(d.BaseDomain, nextRoutes)
	if err != nil {
		return err
	}
	if nextEnabled == d.Enabled && sameDNSRoutes(nextRoutes, d.SplitRoutes) {
		printNetworkDNS(stdout, d)
		return nil
	}

	now := opts.Now().UTC().Unix()
	audit := hostAudit(fs.Name(), store.AuditActionNetworkDNSUpdate, "network", network, now)
	audit.MetadataJSON = marshalAuditMeta(map[string]any{
		"enabledBefore":    d.Enabled,
		"enabledAfter":     nextEnabled,
		"routeCountBefore": len(d.SplitRoutes),
		"routeCountAfter":  len(nextRoutes),
	})
	updated, err := s.PutNetworkDNS(ctx, store.PutNetworkDNSParams{
		NetworkID:   network,
		Enabled:     nextEnabled,
		SplitRoutes: nextRoutes,
		NowUnix:     now,
		Audit:       audit,
	})
	if err != nil {
		return err
	}
	printNetworkDNS(stdout, updated)
	return nil
}

func runDNSGetBaseDomain(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin dns get-base-domain", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	s, err := openDNSStore(ctx, dbPath, pepperPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	d, err := s.GetDNSSettings(ctx)
	if err != nil {
		return err
	}
	printDNSSettings(stdout, d)
	return nil
}

func runDNSSetBaseDomain(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin dns set-base-domain", flag.ContinueOnError)
	var dbPath, pepperPath, domain string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&domain, "domain", "", "Installation DNS base domain (required)")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if err := dnsconf.ValidateBaseDomain(domain); err != nil {
		return err
	}
	s, err := openDNSStore(ctx, dbPath, pepperPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	d, err := s.GetDNSSettings(ctx)
	if err != nil {
		return err
	}
	if domain == d.BaseDomain {
		printDNSSettings(stdout, d)
		return nil
	}

	now := opts.Now().UTC().Unix()
	updated, err := s.UpdateDNSSettings(ctx, store.UpdateDNSSettingsParams{
		BaseDomain: domain,
		NowUnix:    now,
		Audit: store.AuditInput{
			Actor:      "host command: " + fs.Name(),
			Action:     store.AuditActionDNSSettingsUpdate,
			TargetType: "dns_settings",
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"baseDomainBefore": d.BaseDomain,
				"baseDomainAfter":  domain,
			}),
			OccurredAt: now,
		},
	})
	if err != nil {
		return err
	}
	printDNSSettings(stdout, updated)
	return nil
}
