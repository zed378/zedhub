//go:build darwin

package config

const (
	defaultDirectory = "/Library/Application Support/Zedhub"
	DefaultPath      = defaultDirectory + "/agent.json"
	DefaultStateDir  = defaultDirectory + "/agent"
	// ADR-223: /var is a symlink; custody walks must use the physical path.
	DefaultSocket = "/private/var/run/zedhub/agent.sock"
)
