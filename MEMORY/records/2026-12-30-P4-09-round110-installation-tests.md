# Round 110: installation tests in containers (P4-09)

Date: 2026-12-30. Decision: ADR-222. Specification: [P4-09](../specs/P4-09-packages-and-deployment.md), round 3 of 4. Verification status: passed in amd64 containers on the lab VM.

> Correction of the same day: "all three services run" was wrong for the agent. It refused the nftables version of all three systems and was restarted in a loop, which the check did not see ([round 111](2026-12-30-P4-09-round111-agent-from-packages.md)).

## What changed

The owner allowed throw-away containers on the lab VM. `test/packages/install/install.sh` installs two versions of all three packages in containers with systemd, and `images.sh` runs the images with the Compose files. Both remove what they create.

The tests found three faults, which are fixed:

1. **The rpm could not be installed on Fedora.** It claimed `/usr/bin` and other folders of the system, and `rpm` refuses a package whose mode for them differs. It now owns only its own folders. The content test expected the wrong list and was corrected.
2. **`systemctl reload` stopped a relay that serves STUN only.** The relay handled `SIGHUP` only with a certificate, and an unhandled `SIGHUP` ends a process. A test covers it.
3. **The reload failed on a minimal Debian**, which has no `/bin/kill`. The unit now uses the command of the shell.

## Verification

No CI exists (ADR-025). Lab VM, Docker 29.8.2, amd64:

| System | Checks passed |
|---|---|
| Debian 13, systemd 257 | 36 of 36 |
| Ubuntu 24.04, systemd 255 | 36 of 36 |
| Fedora 43, systemd 258 | 35 of 35 |
| Images with Docker Compose 5.6 | 18 of 18 |

- **Packages:** no account, group or service is added or started. All three services run. An upgrade restarts running services and leaves a stopped one stopped. A downgrade succeeds even if the service cannot start. Edited options, keys, the database and the identity stay after removal and purge.
- **AB-20:** an ordinary account cannot use the local socket or read the keys. State folders have mode 0700.
- **Images:** one capability, `no_new_privs`, a read-only root and no shell. Compose refuses a missing state folder and a missing version.

## Not verified

- Real hosts, arm64 and armv7. No tunnel was opened in the containers.
- `network_mode: host` of the Compose files. The tests replace it, so that they use nothing of the shared VM.
- Podman, and MSI and pkg (round 4).
