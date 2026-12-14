# Deployment assets

This directory is reserved for Compose definitions and systemd units, as defined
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
