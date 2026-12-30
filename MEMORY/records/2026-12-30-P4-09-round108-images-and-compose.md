# Round 108: images and Compose files (P4-09)

Date: 2026-12-30. Decision: ADR-222. Specification: [P4-09](../specs/P4-09-packages-and-deployment.md), round 2 of 4. Verification status: images built and inspected, their programs run on Linux, never loaded by a container engine.

## What changed

- `make packages` also writes `*.image.tar` for the controller and the relay on amd64 and arm64. The Go helper writes them itself, so no container engine is needed. The file is an OCI layout with an extra `manifest.json` for older versions of `docker load`.
- An image holds one static program and its license texts. The names start with `localhost/`, and Compose never pulls, so no registry can deliver a foreign image under the same name (AB-23).
- `deploy/compose/controller.yaml` and `relay.yaml` use the folders of the Linux package, a read-only root, one capability, bounded logs and the network of the host.
- [`docs/DEVOPS/05`](../../docs/DEVOPS/05-LINUX-INSTALLATION.md#containers) has the steps.

## Verification

No CI exists (ADR-025).

- The tests in `test/packages` have their own reader for images. It checks every digest and size, the configuration against a fixed form, and each file of the layer against the tarball. Ten changed images are refused. Both Compose files are decoded strictly, and five changed ones are refused.
- On the lab VM the content of both amd64 images ran in a separate mount and network namespace, with a read-only root, no capability except `NET_BIND_SERVICE` and `no_new_privs`. The controller created its database and listened, the relay created its identity and served STUN, and both ended with code 0 after `SIGTERM`. This is no test with Docker or Podman.

Abuse cases: AB-20 (modes, owners, Compose settings), AB-21 (scan of the layer), AB-23 (changed blobs, local names).

## Not verified

- `docker load`, `docker compose config` and a start with an engine. This needs a decision of the owner, because Docker on the lab VM serves other projects.
- The arm64 images were inspected only.
- The programs of this round report the version `dev`; [round 109](2026-12-30-P4-09-round109-program-version.md) changes that (PG-64).
