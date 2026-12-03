//go:build linux

package filter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

const isLinuxPlatform = true

// Config configures a Linux nftables packet-filter manager.
type Config struct {
	// TableName defaults to DefaultTableName ("zedhub_filter"). Tests inside
	// zhlab- namespaces must override this to a zhlab-* name.
	TableName          string
	InterfaceName      string
	TransactionTimeout time.Duration
	NFTBinary          string
}

// NFTManager executes atomic nft -f transactions and nft -j readback checks.
type NFTManager struct {
	mu      sync.Mutex
	table   string
	ifname  string
	timeout time.Duration
	nftBin  string
}

var _ Manager = (*NFTManager)(nil)

// NewManager validates configuration and constructs a Linux nftables manager.
func NewManager(cfg Config) (*NFTManager, error) {
	table := cfg.TableName
	if table == "" {
		table = DefaultTableName
	}
	if err := ValidateTableName(table); err != nil {
		return nil, err
	}
	if err := ValidateInterfaceName(cfg.InterfaceName); err != nil {
		return nil, err
	}
	timeout := cfg.TransactionTimeout
	if timeout <= 0 {
		timeout = DefaultTransactionTimeout
	}
	nftBin := cfg.NFTBinary
	if nftBin == "" {
		nftBin = "nft"
	}
	return &NFTManager{
		table:   table,
		ifname:  cfg.InterfaceName,
		timeout: timeout,
		nftBin:  nftBin,
	}, nil
}

// TableName returns the configured nftables table name.
func (m *NFTManager) TableName() string {
	return m.table
}

// EnsureClosedTable checks for an existing owned table or creates the closed
// ADR-055/056 ruleset before link-up, failing on unknown name collisions.
func (m *NFTManager) EnsureClosedTable(ctx context.Context, allowExistingOwned bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	snap, exists, err := m.readbackLocked(ctx)
	if err != nil {
		if exists {
			return fmt.Errorf("%w: %w", ErrOwnershipCollision, err)
		}
		return err
	}
	if exists {
		if !allowExistingOwned {
			return fmt.Errorf("%w: table inet %s already exists without owned state", ErrOwnershipCollision, m.table)
		}
		_ = snap
		// Restart / existing owned table: close gate and clear live sets immediately.
		script, sErr := RenderFlushGate(m.table)
		if sErr != nil {
			return sErr
		}
		if err := m.applyLocked(ctx, script); err != nil {
			return err
		}
		liveScript, lErr := RenderFlushLiveSets(m.table)
		if lErr != nil {
			return lErr
		}
		if err := m.applyLocked(ctx, liveScript); err != nil {
			return err
		}
		snap, _, rErr := m.readbackLocked(ctx)
		if rErr != nil {
			return rErr
		}
		if len(snap.GateOpen) != 0 || snap.Live4Count != 0 || snap.Live6Count != 0 {
			return fmt.Errorf("%w: failed to close existing owned table", ErrReadbackMismatch)
		}
		return nil
	}

	script, err := RenderCreateClosedTable(m.table, m.ifname)
	if err != nil {
		return err
	}
	if err := m.applyLocked(ctx, script); err != nil {
		return err
	}
	snap, created, rErr := m.readbackLocked(ctx)
	if rErr != nil {
		return rErr
	}
	if !created || len(snap.GateOpen) != 0 {
		return fmt.Errorf("%w: newly created table not verified closed", ErrReadbackMismatch)
	}
	return nil
}

// CloseGate flushes gate_open and verifies by readback that it is empty.
func (m *NFTManager) CloseGate(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	script, err := RenderFlushGate(m.table)
	if err != nil {
		return err
	}
	if err := m.applyLocked(ctx, script); err != nil {
		return err
	}
	snap, exists, rErr := m.readbackLocked(ctx)
	if rErr != nil {
		return rErr
	}
	if !exists || len(snap.GateOpen) != 0 {
		return fmt.Errorf("%w: gate_open not empty after flush", ErrReadbackMismatch)
	}
	return nil
}

// FlushLiveSets clears both live4 and live6 dynamic sets.
func (m *NFTManager) FlushLiveSets(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	script, err := RenderFlushLiveSets(m.table)
	if err != nil {
		return err
	}
	return m.applyLocked(ctx, script)
}

// ReplaceSets atomically replaces all static sets and clears live sets while
// keeping gate_open empty.
func (m *NFTManager) ReplaceSets(ctx context.Context, policy admission.FilterPolicy) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	script, err := RenderReplaceSets(m.table, policy)
	if err != nil {
		return err
	}
	return m.applyLocked(ctx, script)
}

// VerifyStaticSets reads back the table from the kernel and verifies exact
// set contents and gate_open membership.
func (m *NFTManager) VerifyStaticSets(ctx context.Context, policy admission.FilterPolicy, gateOpenIF string) (*TableSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	snap, exists, err := m.readbackLocked(ctx)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: table inet %s absent", ErrReadbackMismatch, m.table)
	}
	if err := VerifyStaticSets(snap, policy, gateOpenIF); err != nil {
		return nil, err
	}
	return snap, nil
}

// OpenGate adds the timed singleton interface name to gate_open and verifies
// by readback that it is present.
func (m *NFTManager) OpenGate(ctx context.Context, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	script, err := RenderOpenGate(m.table, m.ifname, ttl)
	if err != nil {
		return err
	}
	if err := m.applyLocked(ctx, script); err != nil {
		return err
	}
	snap, exists, rErr := m.readbackLocked(ctx)
	if rErr != nil {
		return rErr
	}
	if !exists || len(snap.GateOpen) != 1 || snap.GateOpen[0] != m.ifname || snap.GateTimeout > ttl {
		return fmt.Errorf("%w: gate_open missing %s after open", ErrReadbackMismatch, m.ifname)
	}
	return nil
}

// DeleteTable deletes only the owned inet table.
func (m *NFTManager) DeleteTable(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	_, exists, err := m.readbackLocked(ctx)
	if err != nil {
		if exists {
			return fmt.Errorf("%w: refusing to delete unverified table", ErrOwnershipCollision)
		}
		return err
	}
	if !exists {
		return nil
	}
	script, err := RenderDeleteTable(m.table)
	if err != nil {
		return err
	}
	return m.applyLocked(ctx, script)
}

func (m *NFTManager) applyLocked(ctx context.Context, script string) error {
	_, _, err := m.runNFT(ctx, strings.NewReader(script), "-f", "-")
	return err
}

func (m *NFTManager) readbackLocked(ctx context.Context) (*TableSnapshot, bool, error) {
	out, stderr, err := m.runNFT(ctx, nil, "-j", "list", "table", "inet", m.table)
	if err != nil {
		if errors.Is(err, ErrTransactionUnknownOutcome) {
			return nil, false, err
		}
		if isTableNotFoundStderr(stderr) {
			return nil, false, nil
		}
		return nil, false, err
	}
	snap, pErr := ParseAndVerifyTableJSON(out, m.table, m.ifname)
	if pErr != nil {
		return nil, true, pErr
	}
	return snap, true, nil
}

func isTableNotFoundStderr(stderr string) bool {
	return strings.Contains(stderr, "No such file or directory") ||
		strings.Contains(stderr, "does not exist")
}

func (m *NFTManager) runNFT(parentCtx context.Context, stdin io.Reader, args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(parentCtx, m.timeout)
	defer cancel()

	// #nosec G204 -- binary defaults to "nft" and args are fixed flags + validated identifier.
	cmd := exec.Command(m.nftBin, args...)
	cmd.Stdin = stdin
	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit = MaxNFTReadbackBytes
	stderrBuf.limit = 8192
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, "", fmt.Errorf("%w: start nft: %w", ErrTransactionFailed, err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	select {
	case err := <-waitCh:
		if stdoutBuf.overflow {
			return nil, stderrBuf.String(), fmt.Errorf("%w: nft output exceeded %d bytes", ErrReadbackMismatch, MaxNFTReadbackBytes)
		}
		if err != nil {
			return nil, stderrBuf.String(), fmt.Errorf("%w: %w", ErrTransactionFailed, err)
		}
		return stdoutBuf.Bytes(), stderrBuf.String(), nil
	case <-ctx.Done():
		// ADR-055: cancel and reap the child process, treating outcome as unknown.
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		reapErr := <-waitCh
		return nil, stderrBuf.String(), fmt.Errorf("%w: %w", ErrTransactionUnknownOutcome, errors.Join(ctx.Err(), reapErr))
	}
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		b.overflow = true
		rem := b.limit - b.buf.Len()
		if rem > 0 {
			_, _ = b.buf.Write(p[:rem])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }
