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
	"sync"
	"sync/atomic"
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
	// natted: the NAT table exists or may exist.
	natted bool
	// proof is what the last operation of this manager read back. Every later
	// operation takes it away first, so it never outlives a change attempt.
	proof closedProof
	// run executes nft and reports whether it started. Tests replace it.
	run func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args []string) (bool, error)
	// linkPresent looks for an interface on the host. Tests replace it.
	linkPresent func(name string) (bool, error)
}

// closedProof lets an operation skip a readback that would only repeat the one
// before it, which shortens the time the gate is closed (ADR-140 option C).
// The full check before opening and the one after it always run (ADR-055).
type closedProof int

const (
	proofNone closedProof = iota
	// proofGateClosed: CloseGate read the structure, then an empty gate.
	proofGateClosed
	// proofAllVerified: VerifyStaticSets also matched every static set.
	proofAllVerified
)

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
	m := &nftManager{
		operation: make(chan struct{}, 1),
		table:     table,
		ifname:    cfg.InterfaceName,
		timeout:   timeout,
		nftBin:    nftBin,
	}
	m.run = m.runProcess
	m.linkPresent = linkPresent
	return m, nil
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
	m.proof = proofNone

	if m.unknown {
		return ErrTransactionUnknownOutcome
	}
	if err := m.checkNFTVersionLocked(ctx); err != nil {
		return err
	}
	_, exists, err := m.readbackLocked(ctx, "gate_open")
	replace := ""
	if err != nil {
		if !exists {
			return err
		}
		leftover := false
		if allowExistingOwned && !m.unknown {
			var lErr error
			if leftover, lErr = m.leftoverOfRenamedInterface(ctx); lErr != nil {
				return errors.Join(fmt.Errorf("%w: %w", ErrOwnershipCollision, err), lErr)
			}
		}
		if !leftover {
			return fmt.Errorf("%w: %w", ErrOwnershipCollision, err)
		}
		if replace, err = RenderDeleteTable(m.table); err != nil {
			return err
		}
		exists = false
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
		// A run before this one may have left the NAT table of an exit node.
		if err := m.applyLocked(ctx, liveScript+renderDeleteNAT(m.natTable())); err != nil {
			return err
		}
		snap, exists, rErr := m.readbackLocked(ctx, append(stateSetNames(), "gate_open")...)
		if rErr != nil {
			return rErr
		}
		if !exists || len(snap.GateOpen) != 0 || snap.Live4Count != 0 || snap.Live6Count != 0 || snap.FlowCount != 0 {
			return fmt.Errorf("%w: failed to close existing owned table", ErrReadbackMismatch)
		}
		return nil
	}

	script, err := RenderCreateClosedTable(m.table, m.ifname)
	if err != nil {
		return err
	}
	// Without owned state a NAT table with this name is not ours: "create" then
	// refuses the whole transaction.
	leftover := renderDeleteNAT(m.natTable())
	if !allowExistingOwned {
		leftover = "create " + leftover
	}
	if err := m.applyLocked(ctx, replace+script+leftover); err != nil {
		return err
	}
	m.owned = true
	snap, created, rErr := m.readbackLocked(ctx, append(stateSetNames(), staticSetNames()...)...)
	if rErr != nil {
		return rErr
	}
	if !created || len(snap.GateOpen) != 0 || snap.Live4Count != 0 || snap.Live6Count != 0 || snap.FlowCount != 0 {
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
	m.proof = proofNone

	if _, err := m.requireOwnedLocked(ctx, false); err != nil {
		return err
	}
	if err := m.closeGateLocked(ctx); err != nil {
		return err
	}
	m.proof = proofGateClosed
	return nil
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
	m.proof = proofNone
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

// closeGateLocked reads back only gate_open. Its callers verified the structure
// just before, the flush cannot change it, and nothing opens the gate again
// without a full check. A second listing of the rules would only keep the gate
// closed for longer (ADR-140, ADR-204).
func (m *nftManager) closeGateLocked(ctx context.Context) error {
	script, err := RenderFlushGate(m.table)
	if err != nil {
		return err
	}
	if err := m.applyLocked(ctx, script); err != nil {
		return err
	}
	raw, _, err := m.runNFT(ctx, nil, "-j", "list", "set", "inet", m.table, "gate_open")
	if err != nil {
		return err
	}
	gate, err := parseAndVerifySetJSON(raw, m.table, m.ifname, "gate_open")
	if err != nil {
		return err
	}
	if len(gate.Elem) != 0 {
		return fmt.Errorf("%w: gate_open not empty after flush", ErrReadbackMismatch)
	}
	return nil
}

// FlushLiveSets clears the echo requests and the flows that this node opened.
func (m *nftManager) FlushLiveSets(ctx context.Context) error {
	if err := m.acquireOperation(ctx); err != nil {
		return err
	}
	defer m.releaseOperation()
	m.proof = proofNone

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
	skipReadback := m.proof == proofGateClosed && m.owned && !m.unknown
	m.proof = proofNone

	if !skipReadback {
		if _, err := m.requireOwnedLocked(ctx, true); err != nil {
			return err
		}
	}
	script, err := RenderReplaceSets(m.table, policy)
	if err != nil {
		return err
	}
	switch {
	case needsNAT(policy):
		nat, err := renderNAT(m.natTable(), m.ifname, policy)
		if err != nil {
			return err
		}
		script += nat
		m.natted = true
	case m.natted:
		script += renderDeleteNAT(m.natTable())
	}
	if err := m.applyLocked(ctx, script); err != nil {
		return err
	}
	m.natted = needsNAT(policy)
	return nil
}

// VerifyStaticSets reads back the table from the kernel and verifies exact
// set contents and gate_open membership.
func (m *nftManager) VerifyStaticSets(ctx context.Context, policy admission.FilterPolicy, gateOpenIF string) (*TableSnapshot, error) {
	if err := m.acquireOperation(ctx); err != nil {
		return nil, err
	}
	defer m.releaseOperation()

	// ADR-055 / AB-10: a failed verification supersedes any earlier success.
	m.proof = proofNone
	snap, exists, err := m.readbackLocked(ctx, staticSetNames()...)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: table inet %s absent", ErrReadbackMismatch, m.table)
	}
	if err := VerifyStaticSets(snap, policy, gateOpenIF); err != nil {
		return nil, err
	}
	if err := m.verifyNATLocked(ctx, policy); err != nil {
		return nil, err
	}
	if gateOpenIF == "" && m.owned && !m.unknown {
		m.proof = proofAllVerified
	}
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
	skipReadback := m.proof == proofAllVerified && m.owned && !m.unknown
	m.proof = proofNone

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
	snap, exists, rErr := m.readbackLocked(ctx, "gate_open")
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
	m.proof = proofNone

	if m.unknown {
		return ErrTransactionUnknownOutcome
	}
	snap, exists, err := m.readbackLocked(ctx, "gate_open")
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
	if m.natted {
		script += renderDeleteNAT(m.natTable())
	}
	if err := m.applyLocked(ctx, script); err != nil {
		return err
	}
	m.owned, m.natted = false, false
	if _, exists, err := m.readbackLocked(ctx, "gate_open"); err != nil {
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
	snap, exists, err := m.readbackLocked(ctx, "gate_open")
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
	// Any write voids the proof, even one that fails.
	m.proof = proofNone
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

// readbackLocked verifies the structure of the table and the elements of the
// given sets; the snapshot holds nothing about other sets. The flow sets can
// hold many elements that no policy decides about, and listing them would keep
// the gate closed for longer (ADR-140, ADR-204).
func (m *nftManager) readbackLocked(ctx context.Context, sets ...string) (*TableSnapshot, bool, error) {
	if err := m.checkNFTVersionLocked(ctx); err != nil {
		return nil, false, err
	}
	if m.unknown {
		return nil, false, ErrTransactionUnknownOutcome
	}
	// Reads do not change the table, so they may overlap: this manager changes
	// nothing until all of them ended. They are not one snapshot against another
	// root process, which could also change the table after any check (ADR-204).
	listings := make([]nftResult, len(sets)+1)
	parseErrs := make([]error, len(sets)+1)
	parsedSets := make([]nftJSONSet, len(sets))
	var snap *TableSnapshot
	var failed atomic.Bool
	slots := make(chan struct{}, maxParallelListings)
	var wait sync.WaitGroup
	for i := range listings {
		args := []string{"-j", "-t", "list", "table", "inet", m.table}
		if i > 0 {
			args = []string{"-j", "list", "set", "inet", m.table, sets[i-1]}
		}
		slots <- struct{}{}
		if failed.Load() {
			// The checks below run in order and end at the failure before this one.
			break
		}
		wait.Go(func() {
			defer func() { <-slots }()
			listings[i] = m.execNFT(ctx, nil, args...)
			if listings[i].err != nil {
				failed.Store(true)
				return
			}
			// Parsing here overlaps with the other processes: the gate is
			// closed during most readbacks.
			if i == 0 {
				snap, parseErrs[i] = parseAndVerifyStructureJSON(listings[i].stdout, m.table, m.ifname)
				return
			}
			parsedSets[i-1], parseErrs[i] = parseAndVerifySetJSON(listings[i].stdout, m.table, m.ifname, sets[i-1])
		})
	}
	wait.Wait()
	for _, l := range listings {
		m.unknown = m.unknown || l.unknown
	}
	if m.unknown {
		for _, l := range listings {
			if l.unknown {
				return nil, false, l.err
			}
		}
	}
	if err := listings[0].err; err != nil {
		if isTableNotFoundStderr(listings[0].stderr) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if err := parseErrs[0]; err != nil {
		return nil, true, err
	}
	contents := make(map[string]nftJSONSet, len(sets))
	for i, name := range sets {
		if err := listings[i+1].err; err != nil {
			return nil, true, err
		}
		if err := parseErrs[i+1]; err != nil {
			return nil, true, err
		}
		contents[name] = parsedSets[i]
	}
	if err := snap.fill(contents); err != nil {
		return nil, true, err
	}
	return snap, true, nil
}

func isTableNotFoundStderr(stderr string) bool {
	return strings.Contains(stderr, "No such file or directory") ||
		strings.Contains(stderr, "does not exist")
}

// maxParallelListings bounds the nft processes of one readback.
const maxParallelListings = 8

type nftResult struct {
	stdout  []byte
	stderr  string
	unknown bool
	err     error
}

func (m *nftManager) runNFT(parentCtx context.Context, stdin io.Reader, args ...string) ([]byte, string, error) {
	if m.unknown {
		return nil, "", ErrTransactionUnknownOutcome
	}
	r := m.execNFT(parentCtx, stdin, args...)
	// ADR-055: caller must isolate the owned link before a new manager is used.
	m.unknown = r.unknown
	return r.stdout, r.stderr, r.err
}

// execNFT runs one nft process. It changes nothing in the manager, so several
// reads may run at once.
func (m *nftManager) execNFT(parentCtx context.Context, stdin io.Reader, args ...string) nftResult {
	if err := parentCtx.Err(); err != nil {
		return nftResult{err: fmt.Errorf("%w: %w", ErrTransactionFailed, err)}
	}
	ctx, cancel := context.WithTimeout(parentCtx, m.timeout)
	defer cancel()

	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit = MaxNFTReadbackBytes
	stderrBuf.limit = 8192

	started, err := m.run(ctx, stdin, &stdoutBuf, &stderrBuf, args)
	if started && (ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay)) {
		return nftResult{unknown: true, err: fmt.Errorf("%w: %w", ErrTransactionUnknownOutcome, errors.Join(ctx.Err(), err))}
	}
	if stdoutBuf.overflow || stderrBuf.overflow {
		return nftResult{err: fmt.Errorf("%w: nft output exceeded bounds", ErrReadbackMismatch)}
	}
	if err != nil {
		// AB-21: process-start errors can contain the configured executable path.
		return nftResult{stderr: stderrBuf.String(), err: ErrTransactionFailed}
	}
	return nftResult{stdout: stdoutBuf.Bytes(), stderr: stderrBuf.String()}
}

func (m *nftManager) runProcess(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args []string) (bool, error) {
	// #nosec G204 -- binary defaults to "nft" and args are fixed flags + validated identifier.
	cmd := exec.CommandContext(ctx, m.nftBin, args...)
	// Force C locale so table-not-found stderr detection is independent of host locale.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	// ADR-055: inherited output pipes must not keep reaping blocked indefinitely.
	cmd.WaitDelay = m.timeout
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	return cmd.Process != nil, err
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
