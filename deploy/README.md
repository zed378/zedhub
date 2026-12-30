# Deployment assets

This directory holds Compose files, systemd units, package inputs and alert rules, as defined
in the [repository structure](../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md).
The [Linux agent unit](systemd/zedhubd.service) sets `TimeoutStopSec=25s`
(`initial value`). This allows `10 s` each for the control join and teardown
containment under ADR-145, plus a `5 s` margin (`initial values`).

Kubernetes assets and operators are outside the baseline scope. Do not add them
without an ADR approved by the product owner.

Do not commit secrets, real credentials, private keys, tokens, or host-specific
secret values. Deployment assets must keep local secrets out of source control.

See the [deployment topology specification](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md)
for the authoritative deployment requirements.

## Compose

[`compose/controller.yaml`](compose/controller.yaml) and
[`compose/relay.yaml`](compose/relay.yaml) run the images of `make packages`
(ADR-222). No container engine has run them yet. The
[Linux guide](../docs/DEVOPS/05-LINUX-INSTALLATION.md#containers) has the steps.

## Prometheus alerts

The [`prometheus/`](prometheus/) directory holds example alerting assets for
operator-run Prometheus and Alertmanager (ADR-124, ADR-130, ADR-221):

- `prometheus.example.yml`: example 15 s scrape configuration for
  `zedhub-controller` and `zedhub-relay` on `127.0.0.1` with example ports,
  loading `zedhub-alerts.yml`.
- `zedhub-alerts.yml`: alert rules matching section 22 of
  [`MEMORY/specs/P4-08-metrics-logs-alerts.md`](../MEMORY/specs/P4-08-metrics-logs-alerts.md).
  All thresholds are `initial value` and not measured.
- `zedhub-alerts.test.yml`: `promtool` unit tests with quiet and firing cases
  for every rule.

The metrics listener is off by default and accepts loopback addresses only
(`--metrics-listen` on `zedhub-controller serve`, `metricsListen` in the
`zedhub-relay` configuration). It never binds the public listener or the tunnel.

Validate the configuration, rules, and tests with `promtool`:

```sh
promtool check config deploy/prometheus/prometheus.example.yml
promtool check rules deploy/prometheus/zedhub-alerts.yml
promtool test rules deploy/prometheus/zedhub-alerts.test.yml
```
