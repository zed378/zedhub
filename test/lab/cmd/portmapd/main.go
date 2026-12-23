// Command portmapd plays the port-mapping service of a home router in the NAT
// lab (P2-08). It is an independent implementation of RFC 6887, RFC 6886 and
// UPnP-IGD so that shared bugs with internal/agent/portmap are caught.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const (
	defaultLease        = 3600
	defaultExternalPort = 47000
	defaultHTTPPort     = 5000
	defaultPCPPort      = 5351
	defaultSSDPPort     = 1900
)

var (
	errInvalidArgs = errors.New("invalid arguments")
	errFailed      = errors.New("portmapd failed")

	allowedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("127.0.0.0/8"),
	}
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		// AB-21: raw errors may contain addresses or file paths.
		fmt.Fprintln(os.Stderr, "portmapd: failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	cfg, err := parseArgs(args)
	if err != nil {
		return err
	}
	opts := options{
		pcpPort:  defaultPCPPort,
		ssdpPort: defaultSSDPPort,
		now:      time.Now,
	}
	srv, err := startServer(ctx, cfg, opts)
	if err != nil {
		return errFailed
	}
	return srv.wait()
}

func parseArgs(args []string) (config, error) {
	f := flag.NewFlagSet("portmapd", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var (
		cfg      config
		listen   string
		external string
		lease    int64
		extPort  int
		httpPort int
	)
	f.StringVar(&cfg.mode, "mode", "", "pcp, natpmp, upnp, refuse or silent")
	f.StringVar(&listen, "listen", "", "numeric IPv4 of the inner interface")
	f.StringVar(&external, "external", "", "numeric external IPv4")
	f.StringVar(&cfg.eventsPath, "events", "", "path to the events file")
	f.Int64Var(&lease, "lease", defaultLease, "maximum granted lease in seconds")
	f.IntVar(&extPort, "external-port", defaultExternalPort, "granted external port for PCP and NAT-PMP")
	f.IntVar(&httpPort, "http-port", defaultHTTPPort, "HTTP port for UPnP")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return config{}, errInvalidArgs
	}
	switch cfg.mode {
	case "pcp", "natpmp", "upnp", "refuse", "silent":
	default:
		return config{}, errInvalidArgs
	}
	if cfg.eventsPath == "" {
		return config{}, errInvalidArgs
	}
	if lease < 1 || lease > math.MaxUint32 {
		return config{}, errInvalidArgs
	}
	if extPort < 1 || extPort > math.MaxUint16 {
		return config{}, errInvalidArgs
	}
	if httpPort < 1 || httpPort > math.MaxUint16 {
		return config{}, errInvalidArgs
	}
	var err error
	if cfg.listen, err = parseAllowedIPv4(listen); err != nil {
		return config{}, errInvalidArgs
	}
	if cfg.external, err = parseAllowedIPv4(external); err != nil {
		return config{}, errInvalidArgs
	}
	cfg.lease = uint32(lease)          // #nosec G115 -- range checked above
	cfg.externalPort = uint16(extPort) // #nosec G115 -- range checked above
	cfg.httpPort = uint16(httpPort)    // #nosec G115 -- range checked above
	return cfg, nil
}

func parseAllowedIPv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, errInvalidArgs
	}
	for _, p := range allowedPrefixes {
		if p.Contains(a) {
			return a, nil
		}
	}
	return netip.Addr{}, errInvalidArgs
}
