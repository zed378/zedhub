//go:build !windows && !darwin

package config

const (
	// DefaultPath is the configuration used without --config (ADR-112).
	DefaultPath = "/etc/zedhub/agent.json"
	// DefaultStateDir holds the identity and the state of the agent.
	DefaultStateDir = "/var/lib/zedhub/agent"
	// DefaultSocket is shared by the Unix agent and CLI (ADR-044).
	DefaultSocket = "/run/zedhub/agent.sock"
	// DefaultDNSListen is the loopback address of the resolver (ADR-209, initial value).
	DefaultDNSListen = "127.0.0.55:53"
)
