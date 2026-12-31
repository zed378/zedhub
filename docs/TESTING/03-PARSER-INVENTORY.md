# 03 - Parser Inventory

**Status:** Written on 2026-12-31 for P5-05 (ADR-082, hard rule 9). `test/parsers` compares the registry below with the code.

This document lists parsers in `cmd/` and `internal/` that turn bytes from outside the process into structure, their input source, size limit constant and location, network deadline where applicable, fuzz target status, and seed status.
The first table describes the parsers that were read one by one, with their limits and deadlines. The complete fuzz-target registry at the bottom names every `Fuzz*` function under `cmd/` and `internal/` so `test/parsers` can verify bijection with the source tree.

## Campaign result

On 2026-12-31 all 198 targets ran for 60 s each. 175 passed at once. The other 23 passed after corrections of the runner, of two tests and of one fault in the redaction of logs ([record 119](../../MEMORY/records/2026-12-31-P5-round119-incident-drills-and-updater-host-run.md)). The time is a test setting, not proof that the parsers have no fault.

## Detailed inventory (inspected parsers)

| Category | File / Entry point | Who controls input | Size limit constant (`file:Const`) | Network deadline | Fuzz targets | Seeds |
|---|---|---|---|---|---|---|
| Control protocol | `internal/controlproto/codec.go`, `limits.go` | Controller or agent over gRPC TLS 1.3 | `internal/controlproto/limits.go:MaxControlMessageBytes` (1 MiB), `internal/controlproto/limits.go:MaxSerializedDeltaBytes` (256 KiB), `internal/controlproto/limits.go:MaxControllerIDBytes` (255), `internal/controlproto/limits.go:MaxPreAuthKeyWireBytes` (128), `internal/controlproto/limits.go:MaxClientOpIDBytes` (128), `internal/controlproto/limits.go:MaxProtoRecursionDepth` (16), `internal/controlproto/limits.go:MaxPeersPerView` (49), `internal/controlproto/limits.go:MaxRelayTokenBytes` (659) | `internal/controlproto/limits.go:AuthHandshakeDeadline` (15 s), `internal/controlproto/limits.go:UnaryRPCDeadline` (10 s), `internal/controlproto/limits.go:StreamWriteDeadline` (5 s) | `FuzzBoundedCodec`, `FuzzDecodeAgentMessage`, `FuzzDecodeAgentMessageV11`, `FuzzDecodeControllerMessage`, `FuzzDecodeControllerMessageV11`, `FuzzDecodeControlEnvelope`, `FuzzDecodeNetmapEnvelope`, `FuzzDecodeSubscribeNetmapRequest`, `FuzzDecodePolicyFilter`, `FuzzDecodePathMessages`, `FuzzDecodeCallMeMaybe`, `FuzzDecodePeerView`, `FuzzDecodeSetDiscoKeyRequest`, `FuzzDecodeExitOffer`, `FuzzDecodeRotateNodeKey`, `FuzzDecodeAdvertisedRoutes`, `FuzzParseChallengeTranscript`, `FuzzParseChallengeTranscriptRaw`, `FuzzValidateCanonicalUUID` | `f.Add` in all; committed `testdata/fuzz/` for `FuzzBoundedCodec`, `FuzzDecodeAgentMessage`, `FuzzDecodeControlEnvelope`, `FuzzDecodeControllerMessage`, `FuzzDecodeNetmapEnvelope`, `FuzzParseChallengeTranscript`, `FuzzValidateCanonicalUUID` |
| Netmap receiver | `internal/agent/netmap/receiver.go` | Controller over gRPC stream | Uses `internal/controlproto/limits.go:MaxControlMessageBytes` | Stream deadlines from `controlproto` | `FuzzDecodeAndHandleNetmapEnvelope`, `FuzzNetmapDeltaProperties`, `FuzzNetmapLeaseBounds` | `f.Add` in all |
| Disco probes | `internal/disco/wire.go` (`Classify`, `DecodeEnvelope`, `DecodePlaintext`) | Peer or internet over UDP | `internal/disco/wire.go:WireBytes` (126), `internal/disco/wire.go:PlaintextBytes` (48), `internal/disco/wire.go:HeaderBytes` (38) | UDP socket managed by agent | `FuzzDiscoClassify`, `FuzzDiscoDecode`, `FuzzDiscoPlaintext` | `f.Add` in all |
| Relay protocol (feed) | `internal/relayproto/limits.go`, `validate.go`, `prescan.go`, `codec.go` | Relay or controller over gRPC TLS 1.3 | `internal/relayproto/limits.go:MaxHelloMessageBytes` (1 KiB), `internal/relayproto/limits.go:MaxChallengeMessageBytes` (1 KiB), `internal/relayproto/limits.go:MaxProofMessageBytes` (1 KiB), `internal/relayproto/limits.go:MaxStateMessageBytes` (512 KiB) | `internal/controller/transport/server.go:relayFeedResponseTimeout` | `FuzzCodecUnmarshalFetchStateRequest`, `FuzzCodecUnmarshalFetchStateResponse`, `FuzzDecodeFetchStateRequest`, `FuzzDecodeFetchStateResponse`, `FuzzParseChallengeTranscript`, `FuzzDecodeProofTranscript` | `f.Add` in all |
| Relay protocol (forwarding frames) | `internal/relayproto/frame.go` (`ReadFrame`, `ReadFrameFrom`, `Decode*`) | Agent or relay over TCP/TLS 1.3 | `internal/relayproto/frame.go:MaxFramePayloadBytes` (2048), `internal/relayproto/frame.go:MaxFrameWireBytes` (2052), `internal/relayproto/frame.go:MaxRelayPacketBytes` (1500) | `internal/relay/forward/conn.go` sets `hsDeadline`, `deadPeerTimeout`, `writeDeadline`, `closeWriteDeadline` | `FuzzDecodeRelayFrame`, `FuzzDecodeProofTranscript` | `f.Add` in all |
| Relay token | `internal/relaytoken/token.go` (`Parse`) | Controller (signed) via agent to relay | `internal/relaytoken/token.go:MaxWireBytes` (659), `internal/relaytoken/token.go:MaxPayloadBytes` (593), `internal/relaytoken/token.go:MinWireBytes` (405) | N/A (in-memory) | `FuzzParseRelayToken` | `f.Add` |
| STUN | `internal/stun/stun.go` (`Classify`, `ParseRequest`, `ParseResponse`), `internal/relay/stunserver/server.go` | Internet over UDP | `internal/stun/stun.go:MaxMessageBytes` (128), `internal/relay/stunserver/server.go:ReceiveBufferBytes` (129) | `internal/relay/stunserver/server.go:WriteDeadline` (100 ms) | `FuzzSTUNParseRequest`, `FuzzSTUNParseResponse`, `FuzzSTUNDemuxClassify` | `f.Add` in all |
| NAT-PMP | `internal/agent/portmap/natpmp.go` (`natpmpParseAddress`, `natpmpParseMap`) | Local router over UDP | `internal/agent/portmap/natpmp.go:natpmpAddressLen` (12), `internal/agent/portmap/natpmp.go:natpmpMapLen` (16), `internal/agent/portmap/natpmp.go:natpmpErrorLen` (8) | `internal/agent/portmap/udp.go` `SetReadDeadline` (total 1750 ms schedule) | `FuzzParseNATPMPAddress`, `FuzzParseNATPMPMap` | `f.Add` in all |
| PCP | `internal/agent/portmap/pcp.go` (`pcpParseAnswer`) | Local router over UDP | `internal/agent/portmap/pcp.go:pcpMaxLen` (1100), `internal/agent/portmap/pcp.go:pcpMapLen` (60) | `internal/agent/portmap/udp.go` `SetReadDeadline` (total 1750 ms schedule) | `FuzzParsePCPAnswer` | `f.Add` |
| SSDP | `internal/agent/portmap/ssdp.go` (`ssdpParseAnswer`, `ssdpParseLocation`) | Local LAN / router over UDP | `internal/agent/portmap/ssdp.go:ssdpMaxDatagram` (2048), `internal/agent/portmap/ssdp.go:ssdpMaxDatagrams` (32), `internal/agent/portmap/ssdp.go:ssdpMaxLocationLen` (512) | `internal/agent/portmap/ssdp.go:ssdpDefaultTimeout` (3 s) | `FuzzParseSSDPAnswer` | `f.Add` |
| UPnP / SOAP | `internal/agent/portmap/upnp.go` (`upnpParseDescription`), `soap.go` (`soapParseAnswer`) | Local router over HTTP | `internal/agent/portmap/upnp.go:upnpMaxHeaderBytes` (8192), `internal/agent/portmap/upnp.go:upnpMaxDescriptionBytes` (65536), `internal/agent/portmap/upnp.go:upnpMaxXMLDepth` (32), `internal/agent/portmap/upnp.go:upnpMaxXMLElements` (4096), `internal/agent/portmap/soap.go:soapMaxBodyBytes` (16384) | `internal/agent/portmap/upnp.go:upnpDefaultHTTPTimeout` (3 s) | `FuzzParseDescription`, `FuzzParseSOAPAnswer` | `f.Add` in all |
| DNS wire | `internal/agent/dns/wire.go`, `server.go`, `forward.go` | Loopback local apps and upstream resolvers | `internal/agent/dns/server.go:maxUDPQueryBytes` (512), `internal/agent/dns/server.go:maxEDNSUDPBytes` (1232), `internal/agent/dns/server.go:maxTCPMessageBytes` (4096), `internal/agent/dns/server.go:maxUpstreamReadBytes` (4096), `internal/agent/dns/server.go:maxCompressionJumps` (16), `internal/agent/dns/server.go:maxRRsPerSection` (64), `internal/agent/dns/server.go:maxTotalRRs` (128) | `internal/agent/dns/server.go:tcpConnDeadline` (5 s), `internal/agent/dns/server.go:upstreamTryTimeout` (2 s) | `FuzzHandleQuery`, `FuzzUpstreamAnswer` | `f.Add` in all |
| Host DNS config | `internal/agent/hostdns/validate.go`, `files_parse.go`, `darwin_parse.go` | Local host files (`/etc/resolv.conf`, `dns-backup.state`) | `internal/agent/hostdns/files_parse.go:maxStateBytes` (32 KiB), `internal/agent/hostdns/files_parse.go:maxOriginalBytes` (16 KiB), `internal/agent/hostdns/files_parse.go:maxPreviousResolvers` (8), `internal/agent/hostdns/hostdns_darwin.go:maxResolvConfBytes` (64 KiB) | Local file I/O (no network) | `FuzzValidateConfig`, `FuzzParsePreviousResolvers`, `FuzzRenderResolvConf`, `FuzzDecodeState`, `FuzzParseResolvers` | `f.Add` in all |
| Local socket | `internal/agent/localapi/protocol.go`, `server.go`, `internal/cli/output.go` | Local root / operator group / Administrators | `internal/agent/localapi/protocol.go:MaxRequestBytes` (64 KiB), `internal/agent/localapi/protocol.go:MaxResponseBytes` (1 MiB), `internal/agent/localapi/protocol.go:MaxPeerSelectorBytes` (256), `internal/agent/localapi/protocol.go:MaxControllerURLBytes` (2048), `internal/agent/localapi/protocol.go:MaxPreauthKeyBytes` (128) | `localapi.Server` `ReadDeadline` default 5 s, `OperationDeadline` default 60 s | `FuzzLocalFrameHeader`, `FuzzLocalMetricsPayload`, `FuzzLocalPingPayload`, `FuzzLocalSocketDecode`, `FuzzLocalUpEnvelope`, `FuzzLocalPayloadDecoders`, `FuzzUpPayload`, `FuzzLocalClientResponse`, `FuzzCLIResult`, `FuzzNetcheckResult`, `FuzzDownOperationResult`, `FuzzUpOperationResult`, `FuzzMetricsOutputSafety` | `f.Add` in all |
| HTTP API bodies, queries, headers, cookies | `internal/controller/httpapi/api.go`, `manage.go`, `internal/controller/transport/server.go` | Authenticated admin / browser / internet | `internal/controller/httpapi/api.go:maxAuthBody` (4 KiB), `internal/controller/httpapi/manage.go:maxManagementBody` (16 KiB), `internal/controller/httpapi/manage.go:maxIdempotencyKey` (128), `internal/controller/httpapi/manage.go:etagLen` (45) | `internal/controller/httpapi/api.go:readTimeout` (10 s), `internal/controller/httpapi/api.go:writeTimeout` (20 s), `http.Server.ReadHeaderTimeout` (10 s), `MaxHeaderBytes` (64 KiB) | `FuzzHTTPBoundary`, `FuzzRBACHeadersAndQuery`, `FuzzAuditQuery`, `FuzzParseOrigin` (new), `FuzzCookieToken` (new) | `f.Add` in all |
| Auth tokens & credentials | `internal/controller/auth/token.go`, `internal/cli/secret.go` | Browser cookie, API client, operator stdin/file | `internal/controller/auth/token.go:EncodedTokenLen` (43), `internal/controller/auth/token.go:EncodedAPITokenLen` (48), `internal/cli/secret.go:maxSecretInput` (4096) | N/A | `FuzzAPIToken`, `FuzzCookieToken` (new), `FuzzCLISecretInput`, `FuzzParsePHC`, `FuzzMatchCode`, `FuzzMatchRecoveryCode` | `f.Add` in all |
| Agent configuration | `internal/agent/config/config.go`, `load_posix.go` | Root / Administrator | `internal/agent/config/config.go:maxConfigBytes` (4 KiB), `internal/agent/config/config.go:maxInterfaceNameBytes` (15) | Local file I/O (no network) | `FuzzParse` (`internal/agent/config`) | `f.Add` + `testdata/fuzz/FuzzParse` (3 files) |
| HTTP CONNECT proxy config and response | `internal/agent/control/proxy.go` | Root config and configured proxy server | `internal/agent/control/proxy.go:maxProxyConfigBytes` (4 KiB), `internal/agent/control/proxy.go:maxProxyCredsBytes` (1 KiB), `internal/agent/control/proxy.go:maxProxyResponseBytes` (16 KiB) | `SetDeadline` in `proxy.go` | `FuzzParseProxyConfig`, `FuzzParseHTTPConnectResponse`, `FuzzProxyCredentials`, `FuzzProxyJSON`, `FuzzHTTPConnectReadBoundary`, `FuzzProxyCredentialRoundTrip` | `f.Add` + `testdata/fuzz/` for `FuzzParseProxyConfig`, `FuzzParseHTTPConnectResponse` |
| Relay configuration | `internal/relay/config/config.go`, `load_linux.go` | Root | `internal/relay/config/config.go:MaxConfigBytes` (4 KiB) | Local file I/O (no network) | `FuzzRelayConfig` | `f.Add` |
| Relay identity file | `internal/relay/identity/identity.go` (`loadFromBytes`), `identity_linux.go` | Root-only custody directory | `internal/relay/identity/identity.go:SeedSize` (32) | Local file I/O (no network) | `FuzzLoadIdentity` | `f.Add` |
| Identity & state files | `internal/agent/identity/identity.go`, `internal/agent/state/record.go`, `internal/agent/state/boot_read.go`, `internal/agent/state/boot_linux.go` | Protected state directory / kernel `/proc` | `internal/agent/identity/identity.go:MaxBytes` (4096), `internal/agent/state/record.go:MaxRecordBytes` (2402), `internal/agent/state/record.go:MaxControllerOriginBytes` (2048), `internal/agent/state/boot_read.go:maxBootIDBytes` (128) | Local file I/O (no network) | `FuzzParse` (`internal/agent/identity`), `FuzzParsePending`, `FuzzProtectedRecord`, `FuzzUUIDDecoders` | `f.Add` + `testdata/fuzz/` for `identity.FuzzParse` and `FuzzParsePending` |
| Key files & certificates | `internal/agent/keys/records.go`, `internal/agent/cafile/bundle.go`, `internal/relay/certfile/certfile.go`, `internal/controller/serve/files.go` | Operator / root | `internal/agent/keys/records.go:maxKeyFileBytes` (64 KiB), `internal/agent/cafile/bundle.go:MaxBytes` (64 KiB), `internal/relay/certfile/certfile.go:MaxFileBytes` (64 KiB), `internal/relay/certfile/certfile.go:MaxChainCerts` (16), `internal/controller/serve/files.go:maxTLSFileBytes` (64 KiB) | `internal/controller/serve/files.go:tlsFileReadTimeout` (10 s), `internal/relay/certfile/certfile.go:ReadTimeout` (10 s) | `FuzzKeyRecords`, `FuzzBundle`, `FuzzParse` (`internal/relay/certfile`), `FuzzParseOriginClientCAPEM`, `FuzzParseTLSKeyPairPEM`, `FuzzTLSFileRead`, `FuzzTLSReadFailureErasesBuffer`, `FuzzPepperFile` | `f.Add` in all |
| Netlink & `/proc/net/route` | `internal/agent/netmon/netlink_parse.go`, `route_parse.go` | Linux kernel | `internal/agent/netmon/netlink_parse.go:maxNetlinkBytes` (64 KiB), `internal/agent/netmon/netlink_parse.go:maxNetlinkMessages` (1024), `internal/agent/netmon/netlink_parse.go:maxNetlinkAttrs` (64), `internal/agent/netmon/route_parse.go:maxProcRouteBytes` (256 KiB), `internal/agent/netmon/route_parse.go:maxProcRouteLines` (4096) | Local kernel socket / procfs | `FuzzParseNetlinkMessages`, `FuzzParseIPv4DefaultRoute`, `FuzzParseIPv6DefaultRoute`, `FuzzParseDefaultRoute` | `f.Add` in all |
| `nft` command output | `internal/agent/filter/nft_version.go`, `verify.go`, `routes.go`, `exits.go`, `plan.go` | Local `nft` binary / kernel netfilter | `internal/agent/filter/nft_version.go:maxNFTVersionOutputBytes` (256), `internal/agent/filter/plan.go:MaxNFTReadbackBytes` (1 MiB), `internal/agent/filter/plan.go:MaxTableNameBytes` (64), `internal/agent/filter/plan.go:MaxInterfaceNameBytes` (15) | `internal/agent/filter/plan.go:DefaultTransactionTimeout` (5 s) | `FuzzParseNFTVersion`, `FuzzTableReadback`, `FuzzDecodeRouteElements`, `FuzzDecodeExitElements`, `FuzzFilterIdentifiers` | `f.Add` in all |
| Policy document | `internal/controller/policy/policy.go` | Admin via HTTP API | `internal/controller/policy/policy.go:MaxBytes` (64 KiB), `internal/controller/policy/policy.go:MaxRules` (1000), `internal/controller/policy/policy.go:MaxWork` (100000) | HTTP API request timeout | `FuzzPolicyDocument` | `f.Add` |
| Backup keys, backup files and restore marker | `internal/controller/backup/backup.go` (`ParseRecipients`, `ParseIdentities`, `Decrypt`), `replace.go` (`ParseMarker`) | Root, or whoever wrote the backup file | `internal/controller/backup/backup.go:MaxKeyFileBytes` (64 KiB), `internal/controller/backup/backup.go:DefaultMaxDatabaseBytes` (8 GiB) | Local file I/O | `FuzzParseRecipients`, `FuzzParseIdentities`, `FuzzParseMarker` | `f.Add` in all |
| Update manifest | `internal/update` (`ParseManifest`, `ParseVersion`) | Update source, before and after its signature is checked | See the constants of the package | `zedhubd --update`; the time limits are in `internal/update/install` | `FuzzParseManifest`, `FuzzParseVersion` | `f.Add` in all |
| Release metadata / SBOM / checksums / Sigstore bundles | `internal/release/release.go`, `sigstore.go` | Release bundle | `internal/release/release.go:maxArtifactSize` (64 MiB), `internal/release/release.go:maxMetadataSize` (4 MiB), `internal/release/release.go:maxLicenseBytes` (64 KiB), `internal/release/sigstore.go:maxIdentityBytes` (4096) | Local file I/O | `FuzzParseChecksumsText`, `FuzzVerifySBOM`, `FuzzSigstoreBundle` | `f.Add` in all |
| Metrics listener (no Prometheus input parser) | `internal/obs/metrics/server.go`, `cmd/zedhub-relay/metrics.go` | Loopback scraper (GET only, no request body parsed) | `internal/obs/metrics/server.go:maxHeaderBytes` (4 KiB), `internal/obs/metrics/server.go:maxConnections` (4) | `internal/obs/metrics/server.go:requestTimeout` (5 s) | No Prometheus input parser exists; `FuzzCounterUpdates` covers registry updates | `f.Add` |
| Command arguments | `cmd/zedhubd/command.go`, `cmd/zedhub-controller`, `cmd/zedhub-relay`, `internal/controller/serve/config.go`, `internal/cli` | Local operator / service manager | Go `flag.FlagSet` (no explicit byte cap constant in `cmd/zedhubd/command.go`) | N/A | `FuzzDaemonArguments` (new), `FuzzControllerServeArgumentOutput`, `FuzzRelayArguments`, `FuzzServeArguments`, `FuzzCommandParsing` | `f.Add` in all |

## Findings (missing size limits and open fuzz gaps)

1. **Closed (P5-05): `internal/agent/bootstrap/subnets.go` (`kernelForwarding`).** Now reads through `readKernelForwarding` using `io.LimitReader(f, maxSysctlBytes+1)` with `internal/agent/bootstrap/subnets.go:maxSysctlBytes` (64). Tested by `TestReadKernelForwardingBounds`.
2. **Closed (P5-05): `internal/agent/state/boot_linux.go` (`CurrentBootID`).** Now reads through `internal/agent/state/boot_read.go` (`readBootIDFile`) using `io.LimitReader(f, maxBootIDBytes+1)` with `internal/agent/state/boot_read.go:maxBootIDBytes` (128). Tested by `TestReadBootIDFileBounds`.
3. **Closed (P5-05): Linux `hostdns` file parsers.** Pure functions moved to `internal/agent/hostdns/files_parse.go` without a build tag; covered by `FuzzParsePreviousResolvers`, `FuzzRenderResolvConf`, and `FuzzDecodeState`.
4. **Closed (P5-05): macOS `hostdns` parser.** Pure `parseResolvers` moved to `internal/agent/hostdns/darwin_parse.go` without a build tag; covered by `FuzzParseResolvers`.
5. **No committed `testdata/fuzz/` seed directories** for most fuzz targets (16 seed directories exist under `internal/`). Every `Fuzz*` function listed below has inline `f.Add(...)` seeds.
6. **Command-line flag parsers** (`cmd/zedhubd/command.go`, `internal/controller/serve/config.go`) have no explicit byte-cap constant on argv; Go `flag.FlagSet` relies on OS argv limits.

## Complete fuzz target registry (`cmd/` and `internal/`)

Every `func Fuzz*` under `cmd/` and `internal/` is listed here in canonical `path:FuncName` form for automated verification by `test/parsers`.

- `cmd/zedhub-controller/main_fuzz_test.go:FuzzControllerServeArgumentOutput`
- `cmd/zedhub-relay/main_fuzz_test.go:FuzzRelayArguments`
- `cmd/zedhubd/command_fuzz_test.go:FuzzDaemonArguments`
- `internal/agent/adapters/adapters_test.go:FuzzResolvePeerSelector`
- `internal/agent/admission/admission_test.go:FuzzAdmissionPrefixes`
- `internal/agent/admission/properties_fuzz_test.go:FuzzGateTTLMonotonic`
- `internal/agent/bootstrap/events_fuzz_agent_test.go:FuzzAgentEventFields`
- `internal/agent/bootstrap/views_agent_test.go:FuzzBootstrapViewMaterialization`
- `internal/agent/bsdroute/route_test.go:FuzzContiguousMaskBits`
- `internal/agent/bsdroute/route_test.go:FuzzParseSockaddrMask`
- `internal/agent/cafile/bundle_test.go:FuzzBundle`
- `internal/agent/candidate/candidate_test.go:FuzzCandidateInventory`
- `internal/agent/config/config_test.go:FuzzParse`
- `internal/agent/control/client_test.go:FuzzParseControllerURL`
- `internal/agent/control/client_test.go:FuzzParseHTTPConnectResponse`
- `internal/agent/control/client_test.go:FuzzParseProxyConfig`
- `internal/agent/control/properties_round48_test.go:FuzzControllerURLNormalization`
- `internal/agent/control/properties_round48_test.go:FuzzHTTPConnectReadBoundary`
- `internal/agent/control/properties_round48_test.go:FuzzProxyCredentialRoundTrip`
- `internal/agent/control/proxy_json_test.go:FuzzProxyCredentials`
- `internal/agent/control/proxy_json_test.go:FuzzProxyJSON`
- `internal/agent/daemon/view_test.go:FuzzViewAdapter`
- `internal/agent/discovery/targets_test.go:FuzzRelayMapTargets`
- `internal/agent/dns/dns_test.go:FuzzHandleQuery`
- `internal/agent/dns/dns_test.go:FuzzUpstreamAnswer`
- `internal/agent/enrollflow/controller_fuzz_test.go:FuzzResolveControllerURL`
- `internal/agent/enrollflow/properties_round48_test.go:FuzzControllerBindingAgreement`
- `internal/agent/filter/exits_test.go:FuzzDecodeExitElements`
- `internal/agent/filter/nft_version_test.go:FuzzParseNFTVersion`
- `internal/agent/filter/plan_test.go:FuzzTableReadback`
- `internal/agent/filter/properties_fuzz_test.go:FuzzFilterIdentifiers`
- `internal/agent/filter/routes_test.go:FuzzDecodeRouteElements`
- `internal/agent/hostdns/files_fuzz_test.go:FuzzDecodeState`
- `internal/agent/hostdns/files_fuzz_test.go:FuzzParsePreviousResolvers`
- `internal/agent/hostdns/files_fuzz_test.go:FuzzParseResolvers`
- `internal/agent/hostdns/files_fuzz_test.go:FuzzRenderResolvConf`
- `internal/agent/hostdns/validate_fuzz_test.go:FuzzValidateConfig`
- `internal/agent/identity/identity_test.go:FuzzParse`
- `internal/agent/identity/pending_test.go:FuzzParsePending`
- `internal/agent/install/shared_deadline_test.go:FuzzAB13_ReceiptDeadlineSurvivesConversion`
- `internal/agent/keys/keys_test.go:FuzzIdentityFormatting`
- `internal/agent/keys/storage_boundary_linux_test.go:FuzzKeyRecords`
- `internal/agent/launchd/plist_fuzz_test.go:FuzzPlist`
- `internal/agent/lifecycle/up_boundary_test.go:FuzzLocalPayloadDecoders`
- `internal/agent/lifecycle/up_boundary_test.go:FuzzUpPayload`
- `internal/agent/localapi/protocol_fuzz_test.go:FuzzLocalFrameHeader`
- `internal/agent/localapi/protocol_fuzz_test.go:FuzzLocalMetricsPayload`
- `internal/agent/localapi/protocol_fuzz_test.go:FuzzLocalPingPayload`
- `internal/agent/localapi/protocol_test.go:FuzzLocalSocketDecode`
- `internal/agent/localapi/up_request_fuzz_test.go:FuzzLocalUpEnvelope`
- `internal/agent/netmap/parser_fuzz_test.go:FuzzDecodeAndHandleNetmapEnvelope`
- `internal/agent/netmap/properties_round48_test.go:FuzzNetmapDeltaProperties`
- `internal/agent/netmap/properties_round48_test.go:FuzzNetmapLeaseBounds`
- `internal/agent/netmon/parse_test.go:FuzzParseIPv4DefaultRoute`
- `internal/agent/netmon/parse_test.go:FuzzParseIPv6DefaultRoute`
- `internal/agent/netmon/parse_test.go:FuzzParseNetlinkMessages`
- `internal/agent/ping/packet_darwin_parse_test.go:FuzzParseDarwinReply`
- `internal/agent/ping/probe_test.go:FuzzParseReply`
- `internal/agent/ping/properties_fuzz_test.go:FuzzReplyRoundTrip`
- `internal/agent/ping/summary_test.go:FuzzParseFamily`
- `internal/agent/pktfilter/filter_test.go:FuzzAB17_Packet`
- `internal/agent/portmap/gateway_test.go:FuzzParseDefaultRoute`
- `internal/agent/portmap/natpmp_test.go:FuzzParseNATPMPAddress`
- `internal/agent/portmap/natpmp_test.go:FuzzParseNATPMPMap`
- `internal/agent/portmap/pcp_test.go:FuzzParsePCPAnswer`
- `internal/agent/portmap/soap_test.go:FuzzParseSOAPAnswer`
- `internal/agent/portmap/ssdp_test.go:FuzzParseSSDPAnswer`
- `internal/agent/portmap/upnp_test.go:FuzzParseDescription`
- `internal/agent/prober/prober_test.go:FuzzSetPeerCandidates`
- `internal/agent/resolverfiles/resolverfiles_test.go:FuzzDecodeState`
- `internal/agent/resolverfiles/resolverfiles_test.go:FuzzRender`
- `internal/agent/state/exit_test.go:FuzzDecodeExit`
- `internal/agent/state/record_test.go:FuzzProtectedRecord`
- `internal/agent/state/record_test.go:FuzzUUIDDecoders`
- `internal/agent/wg/cancellation_linux_test.go:FuzzNetlinkDump`
- `internal/agent/wg/device_inprocess_test.go:FuzzAB04_DeviceUAPI`
- `internal/agent/wg/handshake_linux_test.go:FuzzHandshakeFamily`
- `internal/agent/wg/handshake_linux_test.go:FuzzHandshakeNetlink`
- `internal/agent/wg/handshake_test.go:FuzzHandshakeUAPIRoundTrip`
- `internal/agent/wg/handshake_test.go:FuzzHandshakeUAPI`
- `internal/agent/wg/mux_bind_fuzz_test.go:FuzzSTUNDemuxClassify`
- `internal/agent/wg/netlink_linux_test.go:FuzzParseAttrs`
- `internal/agent/wg/netlink_linux_test.go:FuzzParseNetlinkPackets`
- `internal/agent/wg/payload_linux_fuzz_test.go:FuzzNetlinkPayloads`
- `internal/agent/wg/policy_linux_test.go:FuzzParseRuleAndRoute`
- `internal/agent/wg/roundtrip_linux_fuzz_test.go:FuzzAllowedIPReadbackRoundTrip`
- `internal/agent/wg/roundtrip_linux_fuzz_test.go:FuzzHandshakeNetlinkRoundTrip`
- `internal/agent/wg/roundtrip_linux_fuzz_test.go:FuzzNetlinkAttributeRoundTrip`
- `internal/agent/wg/roundtrip_linux_fuzz_test.go:FuzzNetlinkHeaderRoundTrip`
- `internal/agent/wg/roundtrip_linux_fuzz_test.go:FuzzRawNetlinkAttributes`
- `internal/agent/wg/traffic_linux_test.go:FuzzTrafficNetlink`
- `internal/agent/wg/traffic_test.go:FuzzTrafficUAPI`
- `internal/candidateaddr/candidateaddr_test.go:FuzzParseCandidate`
- `internal/cli/controller_test.go:FuzzNormalizeController`
- `internal/cli/localclient/client_test.go:FuzzLocalClientResponse`
- `internal/cli/metrics_test.go:FuzzMetricsOutputSafety`
- `internal/cli/netcheck_test.go:FuzzNetcheckResult`
- `internal/cli/operation_fuzz_test.go:FuzzDownOperationResult`
- `internal/cli/operation_fuzz_test.go:FuzzUpOperationResult`
- `internal/cli/security_test.go:FuzzCLIResult`
- `internal/cli/security_test.go:FuzzCLISecretInput`
- `internal/cli/security_test.go:FuzzCommandParsing`
- `internal/controller/admin/fuzz_round48_linux_test.go:FuzzStoragePathNormalization`
- `internal/controller/admin/fuzz_round48_test.go:FuzzCredentialStateMonotonic`
- `internal/controller/admin/fuzz_round48_test.go:FuzzNetworkName`
- `internal/controller/admin/tls_fuzz_test.go:FuzzParseOriginClientCAPEM`
- `internal/controller/admin/tls_fuzz_test.go:FuzzParseTLSKeyPairPEM`
- `internal/controller/auth/apitoken_test.go:FuzzAPIToken`
- `internal/controller/auth/password/password_test.go:FuzzParsePHC`
- `internal/controller/auth/totp/recovery_test.go:FuzzMatchRecoveryCode`
- `internal/controller/auth/totp/totp_test.go:FuzzMatchCode`
- `internal/controller/backup/fuzz_test.go:FuzzParseIdentities`
- `internal/controller/backup/fuzz_test.go:FuzzParseMarker`
- `internal/controller/backup/fuzz_test.go:FuzzParseRecipients`
- `internal/controller/challenge/fuzz_test.go:FuzzValidateIssueInput`
- `internal/controller/console/console_test.go:FuzzHandlerPath`
- `internal/controller/console/console_test.go:FuzzStartScriptHash`
- `internal/controller/httpapi/api_fuzz_test.go:FuzzCookieToken`
- `internal/controller/httpapi/api_fuzz_test.go:FuzzParseOrigin`
- `internal/controller/httpapi/audit_test.go:FuzzAuditQuery`
- `internal/controller/httpapi/fuzz_round48_test.go:FuzzHTTPBoundary`
- `internal/controller/httpapi/load_test.go:FuzzRBACHeadersAndQuery`
- `internal/controller/ipam/ipam_test.go:FuzzValidateIPv4Prefix`
- `internal/controller/ipam/ipam_test.go:FuzzValidateIPv6ULAPrefix`
- `internal/controller/pepper/fuzz_round48_linux_test.go:FuzzPepperFile`
- `internal/controller/pepper/fuzz_round48_test.go:FuzzSecretCopy`
- `internal/controller/policy/policy_test.go:FuzzPolicyDocument`
- `internal/controller/serve/config_test.go:FuzzServeArguments`
- `internal/controller/serve/config_test.go:FuzzServeConfiguration`
- `internal/controller/serve/config_test.go:FuzzServeOriginConfiguration`
- `internal/controller/serve/files_fuzz_test.go:FuzzTLSFileRead`
- `internal/controller/serve/files_fuzz_test.go:FuzzTLSReadFailureErasesBuffer`
- `internal/controller/store/id_fuzz_test.go:FuzzParseID`
- `internal/controller/store/sqlite/decoder_fuzz_test.go:FuzzDecodeTimeIDCursor`
- `internal/controller/store/sqlite/decoder_fuzz_test.go:FuzzNormalizeNumericEndpoint`
- `internal/controller/store/sqlite/decoder_fuzz_test.go:FuzzSQLiteFixedWidthDecoders`
- `internal/controller/store/tags_test.go:FuzzValidateTagName`
- `internal/controller/store/types_fuzz_test.go:FuzzAuditInputValidateMetadata`
- `internal/controller/store/types_fuzz_test.go:FuzzPageRequestNormalizeLimitProperties`
- `internal/controller/transport/server_test.go:FuzzParseCFConnectingIP`
- `internal/controlproto/candidates_test.go:FuzzDecodePathMessages`
- `internal/controlproto/disco_test.go:FuzzDecodeCallMeMaybe`
- `internal/controlproto/disco_test.go:FuzzDecodePeerView`
- `internal/controlproto/disco_test.go:FuzzDecodeSetDiscoKeyRequest`
- `internal/controlproto/exits_test.go:FuzzDecodeExitOffer`
- `internal/controlproto/parser_inventory_fuzz_test.go:FuzzBoundedCodec`
- `internal/controlproto/parser_inventory_fuzz_test.go:FuzzDecodeControlEnvelope`
- `internal/controlproto/parser_inventory_fuzz_test.go:FuzzDecodePolicyFilter`
- `internal/controlproto/parser_inventory_fuzz_test.go:FuzzParseChallengeTranscriptRaw`
- `internal/controlproto/rotate_test.go:FuzzDecodeRotateNodeKey`
- `internal/controlproto/routes_test.go:FuzzDecodeAdvertisedRoutes`
- `internal/controlproto/transcript_test.go:FuzzParseChallengeTranscript`
- `internal/controlproto/v11_test.go:FuzzDecodeAgentMessageV11`
- `internal/controlproto/v11_test.go:FuzzDecodeControllerMessageV11`
- `internal/controlproto/validate_test.go:FuzzDecodeAgentMessage`
- `internal/controlproto/validate_test.go:FuzzDecodeControllerMessage`
- `internal/controlproto/validate_test.go:FuzzDecodeNetmapEnvelope`
- `internal/controlproto/validate_test.go:FuzzDecodeSubscribeNetmapRequest`
- `internal/controlproto/validate_test.go:FuzzValidateCanonicalUUID`
- `internal/diag/redact_fuzz_test.go:FuzzRedact`
- `internal/diag/redact_fuzz_test.go:FuzzScanForSecretPatterns`
- `internal/disco/fuzz_test.go:FuzzDiscoClassify`
- `internal/disco/fuzz_test.go:FuzzDiscoDecode`
- `internal/disco/fuzz_test.go:FuzzDiscoPlaintext`
- `internal/dnsconf/dnsconf_fuzz_test.go:FuzzNormalizeRoutes`
- `internal/joincode/joincode_test.go:FuzzParse`
- `internal/netmapdigest/digest_test.go:FuzzNetmapDigests`
- `internal/netmapdigest/v2_test.go:FuzzNetmapDigestsV11`
- `internal/obs/metrics/registry_fuzz_test.go:FuzzCounterUpdates`
- `internal/preauthkey/fuzz_round48_test.go:FuzzGeneratedKeyRoundTrip`
- `internal/preauthkey/key_test.go:FuzzParse`
- `internal/relay/certfile/certfile_fuzz_test.go:FuzzParse`
- `internal/relay/config/config_test.go:FuzzRelayConfig`
- `internal/relay/identity/identity_fuzz_test.go:FuzzLoadIdentity`
- `internal/relayproto/codec_test.go:FuzzCodecUnmarshalFetchStateRequest`
- `internal/relayproto/codec_test.go:FuzzCodecUnmarshalFetchStateResponse`
- `internal/relayproto/frame_fuzz_test.go:FuzzDecodeProofTranscript`
- `internal/relayproto/frame_fuzz_test.go:FuzzDecodeRelayFrame`
- `internal/relayproto/relayproto_test.go:FuzzDecodeFetchStateRequest`
- `internal/relayproto/relayproto_test.go:FuzzDecodeFetchStateResponse`
- `internal/relayproto/transcript_test.go:FuzzParseChallengeTranscript`
- `internal/relaytoken/fuzz_test.go:FuzzParseRelayToken`
- `internal/release/release_fuzz_test.go:FuzzParseChecksumsText`
- `internal/release/release_fuzz_test.go:FuzzVerifySBOM`
- `internal/release/sigstore_fuzz_test.go:FuzzSigstoreBundle`
- `internal/strictjson/strictjson_test.go:FuzzCheck`
- `internal/stun/stun_test.go:FuzzSTUNParseRequest`
- `internal/stun/stun_test.go:FuzzSTUNParseResponse`
- `internal/subnet/subnet_test.go:FuzzParse`
- `internal/update/fuzz_test.go:FuzzParseManifest`
- `internal/update/fuzz_test.go:FuzzParseVersion`
