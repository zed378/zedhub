# Rounds 90 and 91: internal DNS and split DNS (P3-09)

Date: 2026-12-28. Decisions: ADR-209 (point 1 by the product owner; points 2 to 13 made by delegation of the owner, who can reopen them). Verification status: verified on the lab VM.

## What changed

- Shared validation (`internal/dnsconf/dnsconf.go`): defines `DefaultBaseDomain = "zedhub.internal"` (replacing `zh.internal` of ADR-014), label rules (`ValidLabel`, lower-case `[a-z0-9-]`, max `63` bytes, no `xn--` prefix), `ValidateBaseDomain` (`4..120` bytes, no `local`/`localhost`/`arpa`), `NormalizeServer` (`1..4` unique numeric global-unicast `ip:port` / `[ipv6]:port`, default port `53`), and `NormalizeRoutes` / `ValidateRoutes` (max `32` split routes, sorted by domain, no overlap with the base domain or reserved zones).
- Control protocol `1.4` (`proto/zedhub/control/v1/control.proto`, `internal/controlproto/dns.go`, `internal/netmapdigest/digest.go`): adds `DnsConfig`, `SplitDnsRoute`, `SelfNode.node_name` (`7`), `PeerView.node_name` (`11`), `NetmapSnapshot.dns_config` (`6`), and `NetmapDelta.dns_config_update` (`7`). Empty `dns_config_update` turns DNS off. Older streams (`1.0` to `1.3`) reject DNS fields. `EnvelopeDigest` uses domain `v6` (`zedhub.netmap.v1/envelope-digest/v6`) when any name or `DnsConfig` is present; `AuthorizationDigest` leaves them out because names grant no access.
- Controller storage and netmap (`internal/controller/store/sqlite/migrations/00016_dns.sql`, `repo_dns.go`, `internal/controller/store/dns.go`, `internal/controller/netmap/hub.go`): migration 16 adds `dns_settings` (singleton) and `network_dns` (off by default, `split_routes` JSON array up to `16,384` bytes; 30 application tables total). Changing `dns_settings.base_domain` checks stored split routes across all networks (including disabled ones). DNS and rename changes emit `network.dns` and `node.renamed` outbox events without incrementing `policy_revision`. Audit actions are `dns.settings.update` and `network.dns.update` (server addresses are not recorded). Invalid labels are omitted from netmaps and never rewritten.
- Management API and host CLI (`internal/controller/httpapi/{dnsroutes,problem,networkroutes}.go`, `internal/controller/admin/admin_dns.go`): adds `GET`/`PUT /api/v1/dns/settings` (`owner` only), `GET`/`PUT /api/v1/networks/{net}/dns` (`network:read` including `member`, `network:update` for `PUT`; single document with one `ETag`, no per-route endpoint), `dnsLabel` on nodes, problem types `dns-route-conflict` (`409`) and `network-name-not-dns-label` (`409`), and host commands `admin dns get|set|get-base-domain|set-base-domain`.
- Local resolver (`internal/agent/dns/{server,table,forward,wire}.go`): loopback-only UDP and TCP resolver (`127.0.0.55:53` default, never the overlay address) using `golang.org/x/net/dns/dnsmessage` with pre-validation limits in `wire.go`. Answers `A`, `AAAA`, and overlay `PTR` (`TTL = 5 s`), empty `NOERROR` for base/network empty non-terminals, `REFUSED` for `ANY`/`AXFR`/`IXFR` and non-`IN` classes, and uniform `NXDOMAIN` for hidden, expired, removed, foreign, and missing names. Forwards split routes (longest suffix wins, `SERVFAIL` with no fallback) and other queries over plain UDP and TCP (retrying truncated UDP over TCP) to up to `8` captured previous resolvers, skipping its own listen address (`upstream_loop`). Bounded LRU cache (`1,024` entries / `1 MiB`, `60 s` positive / `15 s` negative cap) and token-bucket rate limits (`200 qps` total, `50 qps` upstream).
- Linux host integration (`internal/agent/hostdns/{hostdns,hostdns_linux,files_linux,hostdns_other}.go`): Linux-only backends for `systemd-resolved` (via `/usr/bin/resolvectl` with fixed arguments, only in PID 1's network namespace comparing `/proc/1/net/dev`) and regular `/etc/resolv.conf` (in another network namespace only if it is not PID 1's inode; atomic `dns-backup.state` in `stateDir` written before rename; preserves existing `search`/`domain` and safe options while dropping `trust-ad`; leaves externally replaced files alone and returns `ErrModified`). No `resolvconf` backend; no automatic search domain. Non-Linux hosts return `ErrUnavailable`.
- Agent wiring, systemd unit, status, and ping (`internal/agent/bootstrap/{dns,events_linux,run_linux,reset_linux}.go`, `internal/agent/config/config.go`, `internal/agent/localapi/protocol.go`, `internal/agent/adapters/adapters.go`, `internal/cli/output.go`, `deploy/systemd/zedhubd.service`): adds `dnsMode` (`auto`, `systemd-resolved`, `resolv.conf`, `none`) and `dnsListen` (`127.0.0.55:53` default) to agent config; restores `dns-backup.state` on stop, startup crash recovery, and `--reset-identity`; emits fixed `event=dns` reasons (`active`, `disabled`, `unavailable`, `host_failed`, `listen_failed`, `modified_externally`, `restore_failed`, `upstream_failed`, `upstream_loop`, `malformed`, `rate_limited`); adds `CAP_NET_BIND_SERVICE` to `zedhubd.service` (keeping `ProtectSystem=strict`, so plain `/etc/resolv.conf` hosts need a drop-in with `ReadWritePaths=/etc`); adds `dnsState` (`disabled`, `active`, `manual`, `expired`, `unavailable`) and `dnsBaseDomain` to `zedhub status`; and allows `zedhub ping <name>` from the installed view only without querying DNS.

## Correction to ADR-209 point 12

The first text of ADR-209 point 12 compared both the network namespace and the mount namespace with process 1. Because `deploy/systemd/zedhubd.service` gives the agent its own mount namespace, that check would have refused every host that runs our service unit. It was corrected on the same day to compare `/proc/1/net/dev` (avoiding `/proc/1/ns/net`, which needs `CAP_SYS_PTRACE`) and, in another network namespace, inode equality of `/etc/resolv.conf` with `/proc/1/root/etc/resolv.conf`.

## Limits of these rounds

- Internal DNS is off per network by default.
- Host DNS changes exist on Linux only (`hostdns_other.go` returns `ErrUnavailable`).
- There is no `resolvconf` backend; hosts using `resolvconf`, NetworkManager without `systemd-resolved`, or other setups report `unavailable` and stay untouched (`PG-56`).
- The `systemd-resolved` path is tested with a fake command runner only, not on a real host (`PG-56`).
- Upstream DNS is plain UDP and TCP (not encrypted outside the overlay).
- No search domain is set automatically.
- `zedhubd.service` has no write access to `/etc`; a host with a plain `/etc/resolv.conf` needs a drop-in with `ReadWritePaths=/etc`, or DNS reports `unavailable`.
- If another program replaces the managed `/etc/resolv.conf`, the agent leaves the new file alone and reports `unavailable` (`modified_externally`) until DNS starts again.
- `test/lab/dns.sh` covers a plain `/etc/resolv.conf` in a network namespace only. `zedhub ping <name>` is covered by `test/lab/join.sh`, which has a relay path.
- `FR-34`, `C-19`, and `AC-17` in `docs/PLAN/` still name `zh.internal` (design intent, hard rule 15).

## Verification

Status: passed on the lab VM (Linux, Go 1.27.5) and the development laptop (Windows). No CI exists (ADR-025).

| Check | Revision | Result |
|---|---|---|
| Full gate, round 90 (`make check`, race tests, root tests, overlay lab) | `c831edc` | all exit code 0 |
| Full gate, round 91 | `dc15968` | check, root and lab passed. Race run failed: data races inside the test code of `TestAB17_LoopPrevention` and `TestAB04_DNSRateLimitAndCacheBound` |
| Full gate after that fix | `3f10611` | check, root and lab passed. Race run failed: `TestIssueRelayTokens_ConcurrentCalls`, a defect of its test fake (one key shared by several callers) |
| Full gate, last code revision | `5a21430` | all exit code 0 |
| `scripts/build-all.sh` | `3f10611` | passed, after the fix of an interface index that did not fit an `int` on 32-bit Linux |
| `FuzzHandleQuery`, `FuzzUpstreamAnswer`, 20 s each | `dc15968` | no finding |
| `test/lab/dns.sh` | `dc15968` | all 7 steps passed |
| `test/lab/join.sh`, with `ping` by name | `dc15968` | all 8 steps passed |
| `test/lab/acl.sh` | `dc15968` | all steps passed; longest gap during a policy change 104 ms |

The commits after `dc15968` change test code and one bounds check in `internal/agent`, so the three separate labs were not repeated on `5a21430`.

Existing tests in the repository for these rounds:

- `internal/dnsconf/dnsconf_test.go`: `TestValidLabel`, `TestValidateBaseDomain`, `TestNormalizeServer`, `TestAB17_SplitShadowRejected`, `TestNormalizeRoutes`.
- `internal/controlproto/dns_test.go`: `TestDNSFieldsNeedProtocol14`, `TestDNSFieldValidation`, `TestAB04_DNSConfigBoundsBeforeDecode`.
- `internal/netmapdigest/v6_test.go`: `TestDNSGoldenVectorsADR209`, `TestDNSDigestSensitivity`.
- `internal/controller/store/sqlite/dns_test.go`: `TestDNSConfiguration`, `TestSQLite_DNSRouteLimitNoPartial`, `TestSQLite_DNSConfigAuditAtomicRollback`, `TestAB15_DNSConfigStoreAccess`.
- `internal/controller/netmap/dns_test.go`: `TestDNSReachesAgents`.
- `internal/controller/httpapi/dnsroutes_test.go`: `TestAB15_NonOwnerCannotSetBaseDomain`, `TestAB15_DNSConfigCrossNetworkDenied`, `TestDNSRoutes_RoundTripAndUnchanged`, `TestDNSRoutes_ValidationAndConflicts`.
- `internal/controller/admin/admin_dns_test.go`: `TestAdminDNS_LifecycleAndAudit`, `TestAdminDNS_ConflictsErrorsAndUsage`.
- `internal/agent/dns/dns_test.go`: `TestDNSInternalResolution_AAAAPTR`, `TestAB12_DNSHiddenMatchesMissing`, `TestAB12_ReverseHiddenReturnsNXDOMAIN`, `TestAB12_RenameAndRemovalDropOldName`, `TestAB17_PrivateNamesNeverForwarded`, `TestAB17_SplitFailureNoFallback`, `TestAB17_LoopPrevention`, `TestDNSSplitLongestSuffix`, `TestAB04_DNSParserBounds`, `TestAB04_DNSNoAmplification`, `TestAB04_DNSRateLimitAndCacheBound`, `TestDNSUpstreamAnswerMustMatch`, `TestDNSTruncatedAnswerUsesTCP`, `TestDNSCloseStopsGoroutines`, `FuzzHandleQuery`, `FuzzUpstreamAnswer`.
- `internal/agent/hostdns/hostdns_linux_test.go`: `TestAB17_ResolvConfRestoreAndExternalEdit`, `TestDNSBackupCrashBeforeRename`, `TestDNSBackupCrashAfterRename`, `TestDNSBackupWriteFailureLeavesResolvConf`, `TestAB20_DNSSymlinkRefused`, `TestAB20_DNSHostBackupPermissions`, `TestAB20_NamespaceGuard`, `TestHostDNSBindMountedFileIsUnavailable`, `TestResolvedArguments`, `TestPreviousResolvers`, `TestAB21_HostDNSErrorsAreFixed`.
- `internal/agent/bootstrap/dns_test.go`: `TestDNSFollowsTheInstalledView`, `TestAB13_DNSNamesEndWithTheLease`, `TestDNSHostFailures`, `TestAB17_DNSLeavesAnExternalChangeAlone`, `TestDNSRunRestoresOnStop`, `TestDNSRestoreFailureKeepsTheResolver`, `TestReverseZone`.
- `test/abuse/ab_ping_selector_test.go`: `TestAB12_AB21_PingSelectorRefusesMalformedInputWithoutLookup`, `TestAB12_PingNameFindsInstalledPeersOnly`.

Abuse cases mapped: AB-04, AB-12, AB-13, AB-15, AB-17, AB-20, AB-21; see the [coverage map](P3-ab-coverage.md).
