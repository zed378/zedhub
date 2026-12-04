//go:build linux

package filter

import "time"

const isLinuxPlatform = true

// Config configures a Linux nftables packet-filter manager.
type Config struct {
	TableName          string
	InterfaceName      string
	TransactionTimeout time.Duration
	NFTBinary          string
}

// NFTManager executes atomic nft transactions and exact readback checks (ADR-055).
type NFTManager = nftManager

// NewManager validates Linux packet-filter configuration.
func NewManager(cfg Config) (*NFTManager, error) { return newNFTManager(cfg) }
