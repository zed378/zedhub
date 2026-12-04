//go:build !linux

package filter

import (
	"context"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

const isLinuxPlatform = false

// Config configures the packet-filter manager.
type Config struct {
	TableName          string
	InterfaceName      string
	TransactionTimeout time.Duration
	NFTBinary          string
}

// NFTManager is unavailable outside Linux in P1.
type NFTManager struct{}

var _ Manager = (*NFTManager)(nil)

// NewManager returns ErrUnsupportedPlatform on non-Linux operating systems.
func NewManager(Config) (*NFTManager, error) {
	return nil, ErrUnsupportedPlatform
}

// TableName returns DefaultTableName.
func (*NFTManager) TableName() string { return DefaultTableName }

// EnsureClosedTable returns ErrUnsupportedPlatform.
func (*NFTManager) EnsureClosedTable(context.Context, bool) error { return ErrUnsupportedPlatform }

// CloseGate returns ErrUnsupportedPlatform.
func (*NFTManager) CloseGate(context.Context) error { return ErrUnsupportedPlatform }

// CloseGateOnVersionRefusal returns ErrUnsupportedPlatform (ADR-106).
func (*NFTManager) CloseGateOnVersionRefusal(context.Context) error { return ErrUnsupportedPlatform }

// FlushLiveSets returns ErrUnsupportedPlatform.
func (*NFTManager) FlushLiveSets(context.Context) error { return ErrUnsupportedPlatform }

// ReplaceSets returns ErrUnsupportedPlatform.
func (*NFTManager) ReplaceSets(context.Context, admission.FilterPolicy) error {
	return ErrUnsupportedPlatform
}

// VerifyStaticSets returns ErrUnsupportedPlatform.
func (*NFTManager) VerifyStaticSets(context.Context, admission.FilterPolicy, string) (*TableSnapshot, error) {
	return nil, ErrUnsupportedPlatform
}

// OpenGate returns ErrUnsupportedPlatform.
func (*NFTManager) OpenGate(context.Context, time.Duration) error { return ErrUnsupportedPlatform }

// DeleteTable returns ErrUnsupportedPlatform.
func (*NFTManager) DeleteTable(context.Context) error { return ErrUnsupportedPlatform }
