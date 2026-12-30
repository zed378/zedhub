//go:build darwin

package config

const (
	defaultDirectory = "/Library/Application Support/Zedhub"
	DefaultPath      = defaultDirectory + "/agent.json"
	DefaultStateDir  = defaultDirectory + "/agent"
	// ADR-223: /var is a symlink; custody walks must use the physical path.
	DefaultSocket = "/private/var/run/zedhub/agent.sock"
	// DefaultDNSListen avoids a second loopback address, which macOS would have to
	// be given first (ADR-223, initial value).
	DefaultDNSListen = "127.0.0.1:5553"
)
