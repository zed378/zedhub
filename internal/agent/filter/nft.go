package filter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// nftManager executes atomic nft -f transactions and nft -j readback checks.
type nftManager struct {
	operation             chan struct{}
	table                 string
	ifname                string
	timeout               time.Duration
	nftBin                string
	versionChecked        bool
	versionRefused        bool
	refusalCloseAttempted bool
	refusalCloseErr       error
	owned                 bool
	unknown               bool
	// closedVerified is set only by a successful VerifyStaticSets that found the
	// gate empty and is cleared by every later mutation attempt. OpenGate may skip its
	// own pre-open readback, which would repeat that check (ADR-140 option C
	// shortens the closed window). The post-open readback still runs (ADR-055).
	closedVerified bool
}

var _ Manager = (*nftManager)(nil)

// newNFTManager keeps process lifecycle tests independent of host support (P1-09).
func newNFTManager(cfg Config) (*nftManager, error) {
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
	return &nftManager{
		operation: make(chan struct{}, 1),
		table:     table,
		ifname:    cfg.InterfaceName,
		timeout:   timeout,
		nftBin:    nftBin,
	}, nil
}

// TableName returns the configured nftables table name.
func (m *nftManager) TableName() string {
	return m.table
}

// ADR-055 requires one writer through acknowledgement and readback. Make the
// ownership wait cancellable too, so shutdown need not wait for another
// caller's subprocess deadline (AB-05, ADR-098).
func (m *nftManager) acquireOperation(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrTransactionFailed, err)
	}
	select {
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrTransactionFailed, ctx.Err())
	case m.operation <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.releaseOperation()
			return fmt.Errorf("%w: %w", ErrTransactionFailed, err)
		}
		return nil
	}
}

func (m *nftManager) releaseOperation() { <-m.operation }

// EnsureClosedTable checks for an existing owned table or creates the closed
// ADR-055/056 ruleset before link-up, failing on unknown name collisions.
func (m *nftManager) EnsureClosedTable(ctx context.Context, allowExistingOwned bool) error {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	m.closedVerified = false

	if m.unknown {
		return ErrTransactionUnknownOutcome
	}
	if err := m.checkNFTVersionLocked(ctx); err != nil {
		return err
	}
	_, exists, err := m.readbackLocked(ctx)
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
		m.owned = true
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
		snap, exists, rErr := m.readbackLocked(ctx)
		if rErr != nil {
			return rErr
		}
		if !exists || len(snap.GateOpen) != 0 || snap.Live4Count != 0 || snap.Live6Count != 0 {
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
	m.owned = true
	snap, created, rErr := m.readbackLocked(ctx)
	if rErr != nil {
		return rErr
	}
	if !created || len(snap.GateOpen) != 0 || snap.Live4Count != 0 || snap.Live6Count != 0 {
		return fmt.Errorf("%w: newly created table not verified closed", ErrReadbackMismatch)
	}
	if err := VerifyStaticSets(snap, admission.FilterPolicy{}, ""); err != nil {
		return err
	}
	return nil
}

// CloseGate flushes gate_open and verifies by readback that it is empty.
func (m *nftManager) CloseGate(ctx context.Context) error {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	m.closedVerified = false

	if _, err := m.requireOwnedLocked(ctx, false); err != nil {
		return err
	}
	return m.closeGateLocked(ctx)
}

// CloseGateOnVersionRefusal permits only the ADR-106 gate flush. The caller must
// establish protected ownership of the configured table before calling; schema
// adoption is intentionally unavailable on a refused version (ADR-055/057).
// Success acknowledges the flush, not readiness or support for this nft version.
func (m *nftManager) CloseGateOnVersionRefusal(ctx context.Context) error {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	m.closedVerified = false
	if m.refusalCloseAttempted {
		return m.refusalCloseErr
	}
	if err := m.checkNFTVersionLocked(ctx); !errors.Is(err, ErrUnsupportedNFTVersion) {
		if err != nil {
			return err
		}
		return fmt.Errorf("%w: close-only operation requires a refused version", ErrTransactionFailed)
	}
	script, err := RenderFlushGate(m.table)
	if err != nil {
		return err
	}
	// ADR-106: no readback, live-set flush, creation, adoption or retry is allowed.
	m.refusalCloseAttempted = true
	_, _, m.refusalCloseErr = m.runNFT(ctx, strings.NewReader(script), "-f", "-")
	return m.refusalCloseErr
}

func (m *nftManager) closeGateLocked(ctx context.Context) error {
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
func (m *nftManager) FlushLiveSets(ctx context.Context) error {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	m.closedVerified = false

	if _, err := m.requireOwnedLocked(ctx, true); err != nil {
		return err
	}
	script, err := RenderFlushLiveSets(m.table)
	if err != nil {
		return err
	}
	return m.applyLocked(ctx, script)
}

// ReplaceSets atomically replaces all static sets and clears live sets while
// keeping gate_open empty.
func (m *nftManager) ReplaceSets(ctx context.Context, policy admission.FilterPolicy) error {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	m.closedVerified = false

	if _, err := m.requireOwnedLocked(ctx, true); err != nil {
		return err
	}
	script, err := RenderReplaceSets(m.table, policy)
	if err != nil {
		return err
	}
	return m.applyLocked(ctx, script)
}

// VerifyStaticSets reads back the table from the kernel and verifies exact
// set contents and gate_open membership.
func (m *nftManager) VerifyStaticSets(ctx context.Context, policy admission.FilterPolicy, gateOpenIF string) (*TableSnapshot, error) {
	if err := m.acquireOperation(ctx); err != nil {
		return nil, err
	}
	defer m.releaseOperation()

	// ADR-055 / AB-10: a failed verification supersedes any earlier success.
	m.closedVerified = false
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
	m.closedVerified = gateOpenIF == "" && m.owned && !m.unknown
	return snap, nil
}

// OpenGate adds the timed singleton interface name to gate_open and verifies
// by readback that it is present.
func (m *nftManager) OpenGate(ctx context.Context, ttl time.Duration) (err error) {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	// ADR-055 / AB-10: consume verification even when validation fails before a write.
	skipReadback := m.closedVerified && m.owned && !m.unknown
	m.closedVerified = false

	// Reject an invalid lifetime before any nft process runs (ADR-045, AB-10).
	script, err := RenderOpenGate(m.table, m.ifname, ttl)
	if err != nil {
		return err
	}
	// The shortcut needs the verification to come from this same manager with
	// no intervening mutation attempt; otherwise read the gate back first as before.
	if !skipReadback {
		if _, err := m.requireOwnedLocked(ctx, true); err != nil {
			return err
		}
	}
	// ADR-055 / AB-10: register rollback before the open attempt: even a
	// bounded-output error can follow a committed open. Unknown outcomes
	// forbid more nft work until owned-link isolation.
	defer func() {
		if err == nil || m.unknown {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.timeout)
		defer cancel()
		if _, checkErr := m.requireOwnedLocked(cleanupCtx, false); checkErr != nil {
			err = errors.Join(err, checkErr)
			return
		}
		err = errors.Join(err, m.closeGateLocked(cleanupCtx))
	}()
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

// DeleteTable deletes only the verified, closed owned table. The caller must
// first prove that its owned interface and routes are absent (ADR-055/057).
func (m *nftManager) DeleteTable(ctx context.Context) error {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	m.closedVerified = false

	if m.unknown {
		return ErrTransactionUnknownOutcome
	}
	snap, exists, err := m.readbackLocked(ctx)
	if err != nil {
		return err
	}
	if !exists {
		m.owned = false
		return nil
	}
	if !m.owned {
		return ErrOwnershipCollision
	}
	if len(snap.GateOpen) != 0 {
		return fmt.Errorf("%w: deletion requires closed gate", ErrReadbackMismatch)
	}
	script, err := RenderDeleteTable(m.table)
	if err != nil {
		return err
	}
	if err := m.applyLocked(ctx, script); err != nil {
		return err
	}
	m.owned = false
	if _, exists, err := m.readbackLocked(ctx); err != nil {
		return err
	} else if exists {
		return fmt.Errorf("%w: table remains after deletion", ErrReadbackMismatch)
	}
	return nil
}

// ADR-055/057: matching schema alone never proves protected-state ownership.
func (m *nftManager) requireOwnedLocked(ctx context.Context, closed bool) (*TableSnapshot, error) {
	if m.unknown {
		return nil, ErrTransactionUnknownOutcome
	}
	if !m.owned {
		return nil, ErrOwnershipCollision
	}
	snap, exists, err := m.readbackLocked(ctx)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: owned table absent", ErrReadbackMismatch)
	}
	if closed && len(snap.GateOpen) != 0 {
		return nil, fmt.Errorf("%w: operation requires closed gate", ErrReadbackMismatch)
	}
	return snap, nil
}

func (m *nftManager) applyLocked(ctx context.Context, script string) error {
	// Any write voids the "verified closed" shortcut, even one that fails.
	m.closedVerified = false
	if err := m.checkNFTVersionLocked(ctx); err != nil {
		return err
	}
	_, _, err := m.runNFT(ctx, strings.NewReader(script), "-f", "-")
	return err
}

func (m *nftManager) checkNFTVersionLocked(ctx context.Context) error {
	if m.versionRefused {
		return ErrUnsupportedNFTVersion
	}
	if m.versionChecked {
		return nil
	}
	output, _, err := m.runNFT(ctx, nil, "--version")
	if err != nil {
		if errors.Is(err, ErrTransactionUnknownOutcome) {
			return fmt.Errorf("%w: %w", ErrNFTVersionProbeFailed, ErrTransactionUnknownOutcome)
		}
		return ErrNFTVersionProbeFailed
	}
	if err := parseNFTVersion(output); err != nil {
		m.versionRefused = true
		return err
	}
	m.versionChecked = true
	return nil
}

func (m *nftManager) readbackLocked(ctx context.Context) (*TableSnapshot, bool, error) {
	if err := m.checkNFTVersionLocked(ctx); err != nil {
		return nil, false, err
	}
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

func (m *nftManager) runNFT(parentCtx context.Context, stdin io.Reader, args ...string) ([]byte, string, error) {
	if m.unknown {
		return nil, "", ErrTransactionUnknownOutcome
	}
	if err := parentCtx.Err(); err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrTransactionFailed, err)
	}
	ctx, cancel := context.WithTimeout(parentCtx, m.timeout)
	defer cancel()

	// #nosec G204 -- binary defaults to "nft" and args are fixed flags + validated identifier.
	cmd := exec.CommandContext(ctx, m.nftBin, args...)
	// Force C locale so table-not-found stderr detection is independent of host locale.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	// ADR-055: inherited output pipes must not keep reaping blocked indefinitely.
	cmd.WaitDelay = m.timeout
	cmd.Stdin = stdin
	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit = MaxNFTReadbackBytes
	stderrBuf.limit = 8192
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	if cmd.Process != nil && (ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay)) {
		// ADR-055: caller must isolate the owned link before a new manager is used.
		m.unknown = true
		return nil, "", fmt.Errorf("%w: %w", ErrTransactionUnknownOutcome, errors.Join(ctx.Err(), err))
	}
	if stdoutBuf.overflow || stderrBuf.overflow {
		return nil, "", fmt.Errorf("%w: nft output exceeded bounds", ErrReadbackMismatch)
	}
	if err != nil {
		// AB-21: process-start errors can contain the configured executable path.
		return nil, stderrBuf.String(), ErrTransactionFailed
	}
	return stdoutBuf.Bytes(), stderrBuf.String(), nil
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
