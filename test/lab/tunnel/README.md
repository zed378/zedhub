# P1-14 tunnel tooling

## Round 39 first-stream runner

[`run-p1-14.sh`](run-p1-14.sh) prepares the ordered ADR-119 first-stream
experiment. R39 permits the ADR-113 origin binding in temporary protected agent
state only. The runner now calls the execution body. No live result or Bash
validation is claimed here; the coordinator must run the checks below first.

Supply `P114_HOSTNAME` only through the environment, with shell tracing off.
Every local user can read process arguments, so the scripts pass the hostname to
child processes by environment, standard input or protected file only.
Only `--dry-run` is accepted as an argument; any other argument, including any
token value or token-file path, is refused without echo. Root and a nonempty,
valid hostname are required even for dry run. Dry run prints a fixed plan with
`<redacted>` in place of the hostname and creates no files or processes other
than its in-memory Python input validator. It performs no network operations.
`P114_DURATION` defaults to `5m`; the runner accepts 60 seconds through 24 hours
using integer `s`, `m` or `h` units. The minimum is an initial orchestration
value to leave time for authentication and both audited grant changes, not an
acceptance threshold.

Set `P114_IDLE=1` to run the keepalive acceptance mode. In this mode the runner
creates and revokes the synthetic grant before starting the observation window,
then leaves the authenticated stream idle for the requested duration. The fixed
evidence includes `idle_window=true`. The default (`P114_IDLE=0`) keeps the
existing grant churn inside the observation window.

After coordinator review and syntax/tests on Linux, execution needs:

- `P114_CERT_DIR` containing the operator-provisioned `controller.pem`, protected
  `controller.key`, and public `origin-ca.pem`, as specified in [ADR119.md](ADR119.md).
  Default: `$HOME/zerohub-lab/tunnel` (the effective root user's HOME under sudo).
- `P114_BIN_DIR`, an absolute directory containing offline-built
  `zedhub-controller`, `zedhubd`, `zedhub`, `labinject`, `labtls` and
  `zhlab-streamprobe` (default: repository `bin/`). Build `labinject` from
  `./test/lab/overlay/inject`, `labtls` from `./test/lab/overlay/cmd/labtls`,
  and the probe from `./test/lab/tunnel/cmd/streamprobe`.
- By default, `slirp4netns` supplies user-mode public egress in a newly created
  `zhlab-...` namespace using a `zhlab-egress` TAP and its default DNS forwarder.
  It does not create root-network links, routes, rules or sysctls. Namespace
  entry is checked before slirp configuration. Alternatively, `P114_NAMESPACE`
  selects an exclusively reserved, pre-provisioned `zhlab-...` namespace with
  DNS/public HTTPS egress. A root-netns alias is refused by inode comparison.
- Linux/root, nftables 1.1.6, Python 3.13 or later, OpenSSL 3, iproute2 and coreutils.
  The existing owner-managed cloudflared must already point to the ADR-119
  loopback origin. This script never reads connector configuration or tokens,
  starts/signals cloudflared, or changes its settings.

The runner initializes a fresh database **before** admin bootstrap, provisions
one synthetic network, then enrolls an observed agent and a stopped synthetic
grant peer sequentially in that namespace. The second identity supplies a
valid non-self target for ordinary grant create/revoke; it is not a second
observed stream. Their private keys stay on the node host. Config sets
`controllerURL` instead of using `up --controller`, whose argument would show
the hostname; P1-15 lab runs cover that flag. Credentials and state use
owner-only temporary paths outside evidence and are removed on exit. The hostname must never enter repository
files, logs, shell history or evidence; only protected ephemeral agent state
may persist it. The origin runs only on `127.0.0.1:9999`.

With binaries and the existing connector prepared, supply the hostname from an
environment-only operator session, with tracing/history disabled. The following
uses already exported variables. `--preserve-env` puts only their names in the
`sudo` arguments; `sudo NAME=value` would show the hostname to local users:

```bash
export P114_HOSTNAME P114_CERT_DIR
sudo --preserve-env=P114_HOSTNAME,P114_CERT_DIR bash test/lab/tunnel/run-p1-14.sh --dry-run
sudo --preserve-env=P114_HOSTNAME,P114_CERT_DIR bash test/lab/tunnel/run-p1-14.sh
```

For the P1-16 keepalive acceptance procedure, build `zedhub-controller` and
`zedhubd` from the same commit, then run:

```bash
sudo --preserve-env=P114_HOSTNAME,P114_CERT_DIR P114_IDLE=1 P114_DURATION=5m \
  bash test/lab/tunnel/run-p1-14.sh
```

`p1-14: PASS` with `idle_window=true` means the stream survived five idle
minutes through the tunnel. This run supplies transport longevity evidence for
P1-16; it is not ADR-084 origin mTLS evidence.

Only fixed result strings enter the separate `/tmp/zhlab-p114-evidence.*`
directory. Child output is discarded. Cleanup signals and reaps only owned
PIDs, removes the new temporary state directory and its own namespace/DNS file,
and compares root network hashes in memory. It never deletes a supplied
namespace or the certificate directory. A supplied namespace remains reserved until the operator checks
that teardown removed the agent's owned objects, including on failure.

`p1-14: PASS` means the stream window and scoped cleanup completed; `p1-14: FAIL`
means refusal or failure (exit 1; interrupts retain 130/143). Evidence contains
allowlisted fixed strings only. PASS does not establish full P1-14 acceptance.

**Update receipt:** with `P114_VERIFY=1` the probe writes `snapshot` and `update` words to a protected signal file and the runner waits on them (`update_delivery=verified`); without it the result stays `update_delivery=not_verified`. The next paragraph describes the earlier state and is kept for the history.

**Update receipt was not observable in streamprobe (earlier state).** The runner schedules
grant creation and revocation during the observation window, but records
`update_delivery=not_verified`. The probe currently emits neither initial
snapshot readiness nor a post-snapshot update receipt. Before this can prove
update delivery, its owning unit must provide bounded fixed readiness/update
signals, then this runner must wait for those signals instead of elapsed-time
delays. A completed stream window alone cannot close P1-14 or SG-17.

Coordinator checks (not run on the Windows sandbox, where Bash cannot start):

```bash
bash -n test/lab/tunnel/run-p1-14.sh
python3 -m unittest discover -s test/lab/tunnel -p test_run_p114.py
```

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
normal approved CLI flow (`zedhub up`, hostname in `controllerURL`). Its config must
contain the exact controller identity and an ADR-102 CA bundle validating the
**public edge** certificate (not merely the private origin CA); `controllerURL`
must be set to that same HTTPS origin. Its stored binding must be for this same
address. Do not reuse an identity bound to another origin. Stop that test
daemon cleanly before running the probe: it acquires `agent.lock` and refuses
a live daemon sharing its state. Run it on the node host where those private
keys were generated; never copy them to the controller. Confirm teardown left
no overlay gate open.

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
