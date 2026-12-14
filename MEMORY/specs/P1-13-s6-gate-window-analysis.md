# P1-13 — Equal re-apply gate window analysis (U259, R40)

Status: owner input only, 2026-12-07. No code change, new decision, loss allowance or runtime success claim. This is an analysis supplement, not a replacement implementation specification.

## Evidence and governing contracts

The R40 coordinator (local note `.codex-runs/R40/COORDINATOR.md`, not in the repository) reports the round 39 VM run after U233: reconnect loss fell from about nine probes to **exactly one probe, `seq=9, rc=6`**. S6 is **not passing** its zero-loss assertion. The coordinator identifies gate closure as a likely cause, not a proven attribution. S5/S8 and the tunnel test have not run. This unit did not execute the VM or measure a gate duration.

[P1-13 section 05](P1-13-integration-and-abuse-suite.md#05--user-flows-and-state-transitions) requires uninterrupted established ping during controller restart, while requiring a fresh snapshot behind the deny barrier. [ADR-055/056/057](../DECISIONS.md#adr-055--linux-nftables-layout-outbound-echo-permission-and-filter-failure) and [architecture 04](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md#five-step-deny-barrier-adr-055057) require closed, verified installation, bounded live echo tuples, and fresh authenticated restart recovery. ADR-114 makes a new controller history/subscription distinct from an exact duplicate. ADR-118 limits P1 deployment to userspace WireGuard. ADR-126's setup/fan-out targets do not establish a packet-loss budget for this window.

Historical R27 [record](../records/2026-12-06-P1-round27-bootstrap-wiring-parts.md), U146 (local note `.codex-runs/R27/U146.md`, not in the repository), U149 (local note `.codex-runs/R27/U149.md`, not in the repository), U150 (local note `.codex-runs/R27/U150.md`, not in the repository), and U138 (local note `.codex-runs/R25c/U138.md`, not in the repository) supply readiness, shutdown, protected-floor and composition context. Their old status text is not current lab evidence. U233 (local note `.codex-runs/R39/U233.md`, not in the repository) supplies the equal-plan change and explicitly preserves gate closure. Its report identifies a reconciliation needed in ADR-055/P1-09's unconditional live-flush wording; no further exception follows from it.

## Which equality is implemented

In [Installer.Apply](../../internal/agent/install/barrier.go), an **exact envelope duplicate** returns before the barrier when the active snapshot/gate, non-pending record, epoch, sequence, policy revision and envelope digest match, after validation and revision/sequence checks. That existing no-op is not the fresh-history reconnect case.

For a nonduplicate, validation, revision/integrity checks, snapshot deadline calculation, positive TTL and `wg.BuildDeviceSpec` happen before closure. `preserveLive` then requires an already active snapshot and open gate, equal policy revision, a saved active spec, deeply equal peer specs, equal self addresses, and deeply equal filter policy. It skips only `ReplaceSets`; it does **not** skip persistence, dataplane apply, verification or gate operations. A new history/sequence/envelope can pass it. It is an in-memory desired-plan comparison, not a proof of current kernel state. Ordering differences may conservatively miss equality. It is not a general authorization to preserve state across changed revision, closed/expired installation or daemon restart.

## Successful equal re-apply: exact operation sequence

Counts below assume the existing initialized Linux `FileStore`, owned live device/table, cached supported nft version and `preserveLive=true`; failures take separate containment paths. They count source-level manager calls/processes, not elapsed time or scheduler turns.

| Stage | Operations in order | Gate consequence |
|---|---|---|
| Serialize and prepare | Acquire installer `contextMutex` once for the whole `Apply`; validate/build/check as above. | No new closure yet; waiting for this lock is not this apply's closed interval. |
| 1a: close | `filter.CloseGate`: acquire filter mutex; owned-table readback (`nft -j list table`); `nft -f -` flush of `gate_open`; second table readback verifies empty; release filter mutex. | Actual closure starts at the kernel flush commit, before Go sets `i.gateOpen=false`. |
| 1b: pending | Build floor/pending record; `store.Save(pendingRec)`. | Closed across durable persistence. |
| 2: preserve | Skip `filter.ReplaceSets` entirely. | No static-set replacement or `live4/live6` flush. Existing tuples still age naturally. |
| 3: dataplane | `dataplane.Apply(spec)` under its mutex: read link, read WireGuard device, reconcile peers/key/port, reconcile addresses, set link up/MTU, reconcile owned routes. | Still closed; equal peers avoid peer config writes but this is not a read-only method. |
| 4a: verify | `filter.VerifyStaticSets(policy, "")`: one mutex acquisition and one table readback, complete schema/static sets and empty gate checks. Then `dataplane.Verify(spec)` under its mutex: link flags/MTU, key/port/peer identities/exact AllowedIPs, addresses and owned routes. | Closed until every check succeeds. |
| 4b: commit | `store.Save(committedRec)` clears pending with new committed epoch/sequence/digests. | Closed across second durable persistence. |
| 5: reopen | Recompute TTL from current monotonic/wall time and key cutoff. `filter.OpenGate`: acquire filter mutex; owned-table readback requiring empty gate; `nft -f -` adds timed singleton; final table readback checks interface and timeout; release mutex. Cancellation is checked before publishing active fields. | Actual reopening occurs at the kernel singleton-add commit; final readback and Go bookkeeping happen after that. |

Thus a successful equal path has **seven installer events**, as asserted by [TestAB10_AB11_EqualSnapshotPreservesLiveState](../../internal/agent/install/equal_reapply_test.go): `close → pending → apply → verify-filter → verify-device → commit → open`. These span the existing five logical barrier steps; step 2 has no host call.

[filter/nft.go](../../internal/agent/filter/nft.go) makes **7 nft subprocess calls: 2 write transactions + 5 table readbacks** (3 calls in CloseGate, 1 in VerifyStaticSets, 3 in OpenGate). The first readback precedes closure and the last follows reopening. Strictly between the flush and singleton-add commits are 3 table readbacks, both state saves, dataplane Apply/Verify, and the process/acknowledgement overhead surrounding the two boundary commits. No `nft --version` process is needed in this steady initialized path. This count does not include failure cleanup or restart initialization.

[state/store_linux.go](../../internal/agent/state/store_linux.go) takes its store mutex and exclusive directory `flock` **once per Save (2 each)**. With the existing HMAC key, each save checks the prior protected record/floor, encodes the record, creates/writes a temporary file, calls `File.Sync`, closes it, atomically renames it, calls directory `Fsync`, and reads back exact bytes. Total: **2 record writes, 2 renames, 2 file syncs + 2 directory syncs = 4 fsync calls**, plus prior-record and post-write reads. Initial key creation is excluded; this path already has enrolled protected state. `Save` takes no context; file sync and directory lock have no source-level end-to-end cancellation bound.

Other explicit enclosing acquisitions are **1 installer lock, 3 filter mutex acquisitions, and 2 dataplane mutex acquisitions**. These are not every library/internal lock: WireGuard operation/UAPI and netlink helpers also synchronize. Installer serialization holds across all stages, so `CheckLease`, `Down` and coherent installer `Status` wait; a kernel timed gate still expires independently. Waiting on diagnostics/authorization can affect a CLI probe as well as actual packet drops, so a failed probe is not automatically a packet captured at a closed hook.

[wg.Manager.Apply/Verify](../../internal/agent/wg/device_linux.go) do not fsync or call nft. Even with unchanged desired peers, Apply reads device/link/address/route state and calls `setLinkState(up=true, MTU)`; reconciliation may repair differences. U233 avoids ConfigureDevice when key, port and peer reconciliation have no differences. Verify independently re-reads link/device/address/route state. Do not call the entire equal path a host no-op or move this mutating Apply under an open gate without separate reasoning.

## How long the gate is closed

No exact milliseconds or upper bound can be inferred from this source or the supplied single lost probe. Define per agent:

`W = time(kernel singleton-add commit) - time(kernel gate-flush commit)`.

W includes the post-flush acknowledgement/readback, pending Save, dataplane Apply, filter and dataplane verification, committed Save, final TTL check, pre-open readback and singleton-add processing. Successful final readback/publication is outside the actual closed interval, although callers can remain blocked there. Pre-close table inspection and initial lock wait are also outside W. Both sender and receiver enforce gates; the union of A's and B's windows matters to a request and its reply, and those windows need not align.

The nft subprocess timeout is a per-process bound (5 s, `initial value` in architecture 04), not a barrier duration bound. Several bounded calls occur sequentially; lock waits, scheduling, I/O and uncancelable Save prevent multiplying it into a valid total SLA. On failure there may be no reopening: known failures invoke detach/isolation, unknown transaction outcomes require isolation, and final nonpositive TTL returns `ErrLeaseExpired` with the gate still closed. Failed isolation is reported without claiming containment.

The [S6 worker](../../test/lab/overlay/s6.sh) invokes a fresh local CLI `ping --count 1 --probe-timeout 500ms --timeout 2s` then sleeps 0.2 s. Those are script settings, not observed window duration. One lost probe is not evidence of a 500 ms, 700 ms, 1 s or 2 s gate closure; request scheduling, local authorization waits, packet timing, replies and both agents' windows can contribute. ADR-056 live tuples can also expire naturally after 5 s (`initial value`) during a long closed period. Preserving tuples does not freeze their TTL or queue traffic.

## Can an identical effective plan safely stay open?

**Argument for a narrowly proven exception:** during a controller outage the continuously running daemon already keeps the verified, encrypted, policy-limited installation open until its existing lease/key cutoff (ADR-045/057). If an authenticated fresh snapshot changes only control metadata, retaining exactly the existing enforced plan creates no mixed policy/peer/route state. Rule 3 retains authenticated WireGuard with no fallback; rule 4 retains the same default-deny grants/minimal visibility; rule 5 retains every receiving filter rule and bounded echo matcher; rule 6 retains the same exact peer-address AllowedIPs. Publishing a new epoch alone need not require changing packet permissions. The existing exact-envelope no-op shows that every received message does not intrinsically require host mutation.

**Argument against using today's predicate as that proof:** `preserveLive` compares cached desired peers/self/filter, not all active effective fields or actual host state. Same revision alone is insufficient; authorization digest includes identity/key/expiry material and endpoint-only changes need distinct treatment. A stale gate flag, pending record, expired old lease, unknown previous operation, host drift or an endpoint/key/address change cannot be concealed by equality. Apply can currently repair live host state. `OpenGate` requires a closed gate and its renderer/manager is not an atomic refresh API. Extending a timed singleton before verified durable metadata, ignoring old expiry while saving, or replaying an older history could undermine the proof. The single installer lock blocks competing install/lease/down calls but does not stop the kernel clock. ADR-055 currently explicitly orders close before pending and mutation; ADR-057 restart must remain closed regardless of equality on disk.

Any future B implementation therefore needs an explicitly approved contract: verify authenticated freshness and sequence/floor/integrity; require an already open, committed, healthy same-process installation and still-valid old authorization; compare the complete effective plan (identity, key/address/route/endpoint bindings, MTU/listen configuration, grants/filter schema and expiry/cutoff semantics); verify host equality without repair; preserve old TTL during preparation and recheck time after persistence; durably publish fresh metadata before any authorized timeout extension; serialize refresh against all other writers. If proof fails, enter the normal closed barrier or containment path as appropriate. No restart/disk authorization, revocation bypass, live-tuple TTL refresh, widened AllowedIPs or generic open-gate Apply is permitted. Crash points and uncertain refresh outcomes need tests and a defined close/isolate response before implementation.

## S6 gate-window decision — owner options

Context: [P1-13 section 05](P1-13-integration-and-abuse-suite.md#05--user-flows-and-state-transitions) asks for uninterrupted ping across fresh-history reconciliation, while [ADR-055](../DECISIONS.md#adr-055--linux-nftables-layout-outbound-echo-permission-and-filter-failure) closes every nonduplicate apply. The supplied run loses one probe after U233; duration and causal attribution are unmeasured. Leaving the conflict open blocks S6 acceptance, not permission to weaken fail-closed behavior.

Unblocks: P1-13 S6 acceptance and P1-14 evidence review; implementation follow-up would touch P1-09/P1-10.

Options:

- **A. Keep closure, set budget** — retain close/persist/apply/verify/open and have the owner explicitly decide a measured-window loss/time acceptance budget, including what counts as loss at the CLI versus packet layer and whether outage versus reconcile phases differ. Lowest implementation scope, but changes the zero-loss acceptance contract and does not improve continuity. No numeric budget is proposed as fact; measurement precedes a chosen value.
- **B. Prove equal, keep open** — authorize only a fresh authenticated, same-process, fully verified identical effective plan to leave enforcement open while committing control metadata. Keep normal closure for every changed, expired, restarted, pending or uncertain state. Requires a new safe timed-gate refresh/metadata contract, crash analysis, deterministic races/fault tests and Linux packet evidence; highest proof and implementation scope. Potentially removes this closure source, without promising zero CLI loss.
- **C. Shorten closed window (Recommended)** — retain current fail-closed ordering while measuring each phase, then remove demonstrably redundant work or prepare immutable data before closure. Candidate work includes avoiding redundant link-up writes on an already verified equal link, reducing repeated readbacks only where ownership/verification evidence remains equivalent, or reducing process startup overhead through a reviewed owned backend. Keep required pending-before-mutation, durable-commit-before-open and final TTL checks; do not drop fsyncs or blindly move them across the barrier. Moderate scope; cannot guarantee zero loss for arbitrarily timed packets and leaves S6 failing until evidence or an owner-approved acceptance change resolves it.

Recommendation: choose C as the next investigation/optimization direction and retain today's fail-closed barrier while collecting evidence. This preserves accepted safety and avoids treating cached equality as permission to bypass enforcement verification. If the owner requires strict zero-loss reconcile and measurements still show gate-caused loss, separately evaluate B with the stronger proof obligations above. A is a legitimate owner acceptance choice only through a deliberate documented change; this analysis selects neither its budget nor B's exception. C alone is not an S6 acceptance decision.

Follow-on doc changes if chosen: owner/coordinator records the explicit choice in `MEMORY/DECISIONS.md`; update P1-13 section 05/07 and S6 assertions if A changes acceptance; amend ADR-055 and P1-09 section 10 plus architecture 04 if B changes ordering; document any C backend/order change in the affected P1-09/P1-10 contracts and a memory record. Track the measurement/decision under SG-16 and P1-13 rather than inventing a new accepted gap ID. Reconcile U233's existing live-state exception separately. Shared task/progress updates belong to the coordinator.

## Required evidence before accepting any follow-up

On the coordinator's Linux VM, instrument monotonic phase boundaries on both agents without keys, addresses or unbounded labels; distinguish userspace call duration from kernel commit bounds. Correlate pending/commit fsync timings, nft acknowledgements/readbacks, WG/netlink work and CLI request/reply/drop evidence. Keep all namespace objects `zhlab-` scoped and root networking untouched. Repeat S6 for IPv4/IPv6 with deliberately varied probe phase; report distribution and worst observed W as measurements, never universal bounds.

Retain deterministic tests for equal epoch, changed authorization/endpoint/peer keys/AllowedIPs, expiry during save/refresh, cancellation, concurrent Down/CheckLease, pending/committed write failures, unknown nft outcome and crash/restart at every durable boundary. Verify zero unauthorized packets under all failures and ADR-057 fresh-snapshot-only restart. Run the required full Linux race/abuse/lab gates before a behavioral change is called complete. The existing event-order regression establishes ordering with fakes, not W, actual nft process count at runtime, or S6 continuity.

## Measured gate window (coordinator, 2026-12-07, lab VM, three full overlay runs)

Method: a VM-only copy of the build (not committed) logged a monotonic-adjacent wall timestamp (`time.Now`, ns) at each barrier boundary of `Installer.Apply`: before `CloseGate`, after it, after the pending save, after `dataplane.Apply`, after `VerifyStaticSets`, after `dataplane.Verify`, after the committed save, before and after `OpenGate`. 54 applies over three runs (agents A, B, C), unloaded VM (load below 1), real `nft`, real WireGuard device, real state store. These are measurements on one host, not bounds.

| Phase (ms) | Ordinary apply (n=48) median / p90 / max | Equal re-apply, `preserveLive` (n=6) median / p90 / max |
|---|---|---|
| Upper bound W (before close call to after open call) | 62.7 / 70.3 / 72.7 | 48.3 / 49.2 / 56.4 |
| Lower bound (after close call to before open call) | 23.8 / 29.7 / 33.2 | 8.9 / 9.1 / 11.9 |
| `CloseGate` call (3 nft calls) | 21.5 / 27.9 / 29.8 | 24.1 / 25.0 / 27.6 |
| Pending save | 0.1 / 0.2 / 0.2 | 0.1 / 0.2 / 0.2 |
| `dataplane.Apply` | 17.0 / 22.2 / 25.8 | 1.2 / 1.4 / 1.5 |
| `VerifyStaticSets` (1 nft readback) | 6.1 / 7.1 / 7.8 | 6.4 / 6.6 / 8.8 |
| `dataplane.Verify` | 0.6 / 1.0 / 1.8 | 0.9 / 1.1 / 1.2 |
| Committed save | 0.1 / 0.2 / 0.6 | 0.1 / 0.2 / 0.2 |
| `OpenGate` call (3 nft calls) | 14.9 / 17.3 / 18.6 | 15.5 / 16.0 / 16.9 |

Findings:
- The true closed interval (kernel flush commit to singleton-add commit) lies between the lower and the upper bound: for an equal re-apply roughly 9 to 56 ms, estimated about 25 ms (the lower bound plus the post-flush readback inside `CloseGate` and the pre-add readback inside `OpenGate`, each about 7 ms). Ordinary applies are about 24 to 73 ms. These are tens of milliseconds, not hundreds.
- Both saves cost about 0.1 ms here (fast storage on this VM); they are not the dominant term. On slower storage the fsync cost can change this.
- The equal path already removed the largest ordinary-apply cost (`dataplane.Apply`, 17 ms to 1.2 ms). What remains is dominated by the six nft calls (about 36 ms of subprocess time inside close and open) plus one verify readback (6 ms).
- S6 on these three runs: the zero-loss assertion failed in 2 of 3 runs, one lost probe each. Both agents re-apply at the same moment after a restart, so a request and its reply can meet either agent's closed interval; with a probe roughly every 0.7 s the chance that one probe meets a window of tens of milliseconds on either side is of the order of ten percent per run. This is a plausibility estimate, not an attribution: the lost probe was not matched to a gate timestamp.

Implication for the options: C (shorten the window) can reduce W by cutting redundant nft readbacks or subprocess overhead, but with nft subprocesses it will not reach zero, so it cannot by itself make a zero-loss assertion deterministic. A (loss budget) matches what the system can promise. B (stay open when provably identical) is the only option that can reach zero, at a high proof cost. Nothing here changes the fail-closed behavior; no code was changed.

## Option C applied (coordinator, 2026-12-07): one redundant readback removed

Change: `nftManager.OpenGate` no longer reads the table back just before adding the gate singleton when the immediately preceding filter operation in this manager was a successful `VerifyStaticSets` that found the gate empty and no ruleset write happened since (`closedVerified`, cleared by every write, including a failed one). The post-open readback and the close-side readbacks are unchanged, the barrier order (ADR-055) is unchanged, and any other open still reads back first. Tests: `TestAB10_OpenGateSkipsRedundantReadbackAfterVerify`, `TestAB10_OpenGateShortcutVoidedByIntermediateWrite`, `TestAB10_OpenGateReadsBackAgainAfterClose` (fake nft process, count of `-j` readbacks).

Measured again with the same VM-only instrumentation (77 ordinary and 6 equal applies over three runs; the VM had load from other tenants in this series, so single outliers up to 1.7 s appeared in the `CloseGate` call and are not attributable to this change):

| Phase (ms, median) | Before | After |
|---|---|---|
| `OpenGate` call, ordinary apply | 14.9 | 9.1 |
| `OpenGate` call, equal re-apply | 15.5 | 9.3 |
| Equal re-apply, upper bound W (median / max) | 48.3 / 56.4 | 41.9 / 59.5 |
| Equal re-apply, lower bound | 8.9 | 8.6 |

The saving is about 6 ms per apply, which is one nft subprocess call inside the closed interval. The lower bound does not show it because it excludes the internals of `OpenGate`; the estimated true closed interval of an equal re-apply drops from about 25 ms to about 19 ms. This is a small gain (roughly a fifth to a quarter of the estimate), well inside the run-to-run noise of the upper bound, and it cannot make the interval zero while the gate is changed through `nft` subprocesses. Further reductions need a different backend (direct netlink) or option B, each needing its own decision. ADR-140's budget stays as is.
