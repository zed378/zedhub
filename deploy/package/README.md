# Package inputs (P4-09, ADR-222)

`zedhub.yaml`, `zedhub-controller.yaml` and `zedhub-relay.yaml` are shared by
the deb and rpm builders. `layout.yaml` sets the modes of added documentation
and parent directories. Every archive entry has explicit mode, owner, group
and commit time; no archive metadata is taken from the checkout or NTFS.

Run from the repository root, with the Go module cache already populated:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off bash scripts/build-all.sh
bash scripts/package.sh dist dist/packages-a
bash scripts/package.sh dist dist/packages-b
ZEDHUB_PACKAGE_DIR="$PWD/dist/packages-a" go test ./test/packages
```

The script finds nfpm v2.49.2 in the **main checkout's** `.tools/bin`, using
the shared Git directory. `NFPM_BIN` can point to the same pinned executable
elsewhere; its embedded module and compiler versions are checked. The Go
compiler and shipped binaries must match Go 1.27.5. Missing tools fail with
an explanation; nothing is downloaded. `TestNFPMBuildsReproduciblePackages`
packages the output of `build-all.sh` in `ZEDHUB_BUILD_DIR` twice and compares
every byte. It skips without that variable or without nfpm. `make packages`
does all of these steps.

The package helper is in `test/package-tools`, beside the existing developer
release tools. It verifies all artifacts listed in `build-manifest.txt`,
requires the Linux matrix, and resolves only the modules recorded by
`go version -m` for each shipped program. `go list -m -json module@version`
finds the cached module directory offline. The helper copies its top-level
LICENSE, LICENCE, COPYING, UNLICENSE, NOTICE and COPYRIGHT files and rejects
modules without a license text. The Go toolchain license is included too.
An agent package holds the union for its daemon and CLI, not the controller's
dependencies. Each package/architecture has one binary-inventory SBOM shared
by its deb, rpm and tarball. `SHA256SUMS` covers those files and SBOMs.
The inventory keeps an SPDX identifier `unknown` if the existing SBOM reader
cannot find an explicit SPDX header; it does not infer one from the text.
That does not waive the full license-text requirement or the separate
release-signing and license-review gates.

There is one source agent unit in `deploy/systemd/zedhubd.service`. The helper
changes only `/usr/local/bin/zedhubd` to `/usr/bin/zedhubd` in the staged unit.
This keeps source-install instructions intact without a second copy whose
hardening could drift. Tests compare the whole staged unit with that one
substitution. Controller and relay source units already use `/usr/bin`.

The shared POSIX maintainer scripts are rendered with fixed service and state
names. dpkg calls `configure [old-version]`, `remove`, `upgrade` and `purge`;
RPM passes package counts (1/2+ after install/upgrade, 0 on final erase).
No service is enabled or started on installation. An upgrade uses
`try-restart`, which leaves a stopped service stopped. A failed start does not
leave the package half-installed. Removal stops and disables the service;
even purge preserves operator-created files and state. The deb manager
removes only its own configuration file, `controller.env`, on purge.
RPM's ordinary `config|noreplace` erase semantics can remove an unchanged
template or save an edited file as `.rpmsave`. It holds options only, so this
is accepted (P4-09 §5).

Tarballs contain the same target tree and its role-specific README. They
have no maintainer-script side effects. They use sorted Go tar headers and
gzip with fixed timestamps and OS byte. nfpm uses gzip for both formats,
a fixed RPM build host and `SOURCE_DATE_EPOCH` from the commit. Two builds
on one host are not proof of Windows/Linux byte identity: that comparison
and tests on real hosts remain required. `test/packages/install/install.sh`
tests two versions in containers of Debian, Ubuntu and Fedora, and `images.sh`
the images. An rpm does not own the folders of the system, because Fedora
refuses such a package.

The controller and the relay also get `*.image.tar`, written by the helper
without a container engine. It is an OCI layout with an extra `manifest.json`
for older versions of `docker load`. The one layer holds the program and the
license texts of the tarball. The tag is the version with `-` for `~`, and the
name starts with `localhost/`.

No trusted signed release exists yet (SG-09). Development artifacts are
`0.0.0~dev.<full-commit>` unless HEAD has exactly one `vX.Y.Z` tag and both
the recorded build source and packaging checkout are clean. `build-all.sh`
records `source_commit`, `source_dirty` and the version that
`build-version.sh` puts into every program (PG-64); a different version or commit is rejected.
Older manifests without source metadata are development-only. Multiple
release tags fail rather than picking one silently. A tagged controller
also needs the complete console assets in the binary, not just a built
console in the checkout. Output folders must be new or empty.

## Windows archive (ADR-238)

With `wintun.dll` in the build output (`make wintun`), the helper also writes
`zedhub_<version>_windows_amd64.zip`. It refuses a DLL whose digest differs
from the value in the agent, and skips the archive if there is no DLL. The
archive holds `INSTALL.txt` from this folder. It is not signed.

## Web console

If the controller embeds a built console, its packages also hold the license
texts of the npm packages in the browser bundle, and its SBOM lists them. The
texts come from `console/node_modules`, so run `make console` first.
