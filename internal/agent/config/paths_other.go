//go:build !windows

package config

const (
	// DefaultPath is the configuration used without --config (ADR-112).
	DefaultPath = "/etc/zedhub/agent.json"
	// DefaultStateDir holds the identity and the state of the agent.
	DefaultStateDir = "/var/lib/zedhub/agent"
)
