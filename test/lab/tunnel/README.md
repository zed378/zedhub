# P1-14 tunnel tooling

**Round 31 / ADR-119:** use [the first-stream experiment](ADR119.md) for the
loopback-only `127.0.0.1:9999` test without origin mTLS. It uses the existing
cloudflared process and never handles its token. SG-17 stays open. The older
instructions below describe the separate full origin-mTLS preparation; their
origin capability gate does not block the explicitly limited ADR-119 experiment.

## Earlier full origin-mTLS preparation (not the ADR-119 experiment)

Preparation only. No real Cloudflare tunnel result is recorded here. ADR-021,
ADR-034, ADR-049, ADR-084 and ADR-085 govern this experiment. P1-14 remains
blocked until the coordinator reviews real evidence. Use synthetic nodes and
an isolated test controller. This helper does not configure networking, change
firewalls, create namespaces, or install services on the shared VM.

## Origin capability gate

The origin must require the dedicated cloudflared client certificate issued
by the operator private CA, and cloudflared must validate the controller's
certificate. Enabling HTTP/2 or setting `originServerName` and `caPool` provides
server validation only; it does not supply a client certificate. **Do not use
`noTLSVerify`, HTTP, a direct-origin bypass or disable origin mTLS to get this
test to pass.** This offline unit could not verify a cloudflared version or
configuration supporting the required dedicated client identity. If the
installed connector cannot do this, stop and report SG-17 to the coordinator;
do not choose a replacement topology or authentication mechanism silently.

Before using `--origin-mtls-verified`, the owner must record evidence of the
connector version and supported client-certificate mechanism, correct private-CA
origin verification, refusal without/wrong client certificate, and a private
origin reachable only from the connector host/network. The flag is an operator
attestation, not an automated certificate check. It must not be used merely
because the tunnel process starts. Keep source attribution disabled: current
controller validation refuses `--cloudflare-overwrites-ip` pending SG-17.

## Owner setup (online, outside this agent session)

1. Use a Cloudflare account with a test zone and an owner-selected hostname.
   In Cloudflare's tunnel dashboard create a **remotely managed** Cloudflare
   Tunnel named for this test. Do not install the suggested system service or
   paste its token-bearing command into shell history. This launcher uses the
   returned connector token via `TUNNEL_TOKEN`, never a token argument.
2. Once the origin capability gate above is satisfied, add a published
   application route for the test hostname to the private controller HTTPS
   listener (for a connector on the controller host, `https://127.0.0.1:8443`,
   port is an initial value, ADR-039). Enable gRPC for the zone and HTTP/2 to
   origin. Configure origin hostname verification, private-CA trust, and the
   verified dedicated client-certificate mechanism. Keep all credentials and
   CA signing keys outside the repository and lab evidence directory. The
   dashboard creates the hostname DNS route; record its existence without
   recording account credentials. Do not also create a locally managed tunnel.
3. Start the test controller with existing bootstrap/database/pepper/TLS
   options plus `--origin-mtls --origin-client-ca <private-client-ca.pem>
   --allowed-tunnel-cidr 127.0.0.1/32 --mandatory-tunnel
   --source-attribution none --listen 127.0.0.1:8443` for a same-host connector.
   These addresses are examples; use the actual verified private topology.
   Do not enable the rejected `--cloudflare-overwrites-ip` option. No command
   here grants permission to modify root-namespace rules on the shared VM.
4. Start the connector in a foreground terminal. Either supply an existing
   owner-only regular token file by path or enter the token without history:

   ```bash
   # No network; requires python3 and cloudflared in PATH. Token is optional.
   python3 test/lab/tunnel/tunnel.py --dry-run
   # File is operator-provisioned outside the repo, mode 0600, current owner,
   # one hard link, no symlink; all group/other permissions are refused.
   python3 test/lab/tunnel/tunnel.py --token-file /secure/test-connector.token --dry-run
   python3 test/lab/tunnel/tunnel.py --token-file /secure/test-connector.token --origin-mtls-verified
   # Alternatively, in Bash with tracing OFF (never bash -x):
   set +x
   read -r -s -p 'Connector token: ' TUNNEL_TOKEN
   export TUNNEL_TOKEN
   python3 test/lab/tunnel/tunnel.py --origin-mtls-verified
   unset TUNNEL_TOKEN
   ```

   The launcher never creates a token file, never puts the token in argv, and
   suppresses raw connector stdout/stderr to avoid credential leakage (AB-21).
   It removes inherited `SSLKEYLOGFILE` so this launcher cannot enable TLS key
   logging through that environment variable. Never retain the public hostname
   in command transcripts or evidence; replace it with a placeholder (R36 U209).
   It does not install a service, auto-update, retry a failed child, or run a
   network preflight. A dry run checks binary presence and optional credential
   safety; it does **not** validate remote routing or certificate support.
   Process environments remain visible to the same user/root: use a dedicated
   operator session, never environment dumps, debug tracing, or crash captures.
   Stop with terminal Ctrl-C; revoke/delete the test tunnel in the dashboard
   after the experiment. No broad process-kill or network cleanup is needed.

## Single-stream observation

Build on Linux with the existing module cache (no remote tools):

```bash
GOTOOLCHAIN=local GOPROXY=off go build -o /tmp/zhlab-streamprobe ./test/lab/tunnel/cmd/streamprobe
python3 -m unittest discover -s test/lab/tunnel -p test_tunnel.py
GOTOOLCHAIN=local GOPROXY=off go test -race -count=1 -timeout=60s ./test/lab/tunnel/cmd/streamprobe
```

Enroll a synthetic test agent through the public tunnel hostname using the
normal approved CLI flow. Its config must explicitly contain `controllerURL`
set to that HTTPS hostname, the exact controller identity, and an ADR-102 CA
bundle validating the **public edge** certificate (not merely the private
origin CA). Its stored binding must be for this same address. Do not reuse an
identity bound to another origin. Stop that test daemon cleanly before running
the probe: it acquires `agent.lock` and refuses a live daemon sharing its state.
Run it on the node host where those private keys were generated; never copy
them to the controller. Confirm teardown left no overlay gate open.

```bash
# Example observation only; 30m is an operator-selected initial duration,
# not an approved P1 acceptance threshold. Duration is required (1s..24h).
sudo /tmp/zhlab-streamprobe --config /secure/test-agent.json --duration 30m
```

The probe uses the production TLS 1.3 control client, version hello and machine
challenge AUTHENTICATE. It subscribes on one Connect stream, requires an initial
snapshot addressed to its node/network, and checks subsequent epoch/sequence/
revision progression. It makes no reconnect attempt. Its deadline includes the
15 s authentication budget (initial value) plus 1 s observation margin; success
requires at least the requested interval **after** the first snapshot. Any early
close, failed handshake, malformed wrapper or interrupted run fails. All printed
errors are fixed strings. No key or envelope contents are printed or persisted.

It does not install or validate a complete netmap through the receiver/filter,
grant packet authority, send user traffic, or prove lease/restart correctness.
An idle open stream demonstrates transport longevity only. Arrange a normal
audited test grant change during observation and independently verify a new
netmap at the real agent for delivery evidence. Review ordinary bounded safe
controller events; do not capture TLS plaintext, request bodies, tokens or key
files. Extend evidence with enrollment, replay rejection and header/mTLS checks
required by P1-06 section 21; this probe alone cannot close SG-17.

Record commit, date, host/Go/cloudflared versions, topology, chosen duration,
exact commands and exit codes, elapsed observation and fixed probe result,
origin negative tests, stream update evidence and cleanup in the coordinator's
local record (ADR-025). No CI and no tunnel success claim without an observed
real run. The owner still needs to choose/review an acceptance duration.
