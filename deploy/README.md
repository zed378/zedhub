# Deployment assets

This directory is reserved for Compose definitions and systemd units, as defined
in the [repository structure](../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md).
No deployment definitions or service units are provided here yet.

Kubernetes assets and operators are outside the baseline scope. Do not add them
without an ADR approved by the product owner.

Do not commit secrets, real credentials, private keys, tokens, or host-specific
secret values. Deployment assets must keep local secrets out of source control.

See the [deployment topology specification](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md)
for the authoritative deployment requirements.
