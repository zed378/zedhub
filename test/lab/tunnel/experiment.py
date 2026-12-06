#!/usr/bin/env python3
"""ADR-119 owner-run experiment; no cloudflared token or network configuration."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

MAX_BUNDLE = 64 * 1024  # ADR-102.
MAX_CAPTURE = 128 * 1024  # Initial tool capture bound, not a protocol limit.
TIMEOUT = 20  # Initial subprocess/network timeout in seconds.


class Failure(Exception):
    """AB-21: diagnostics never interpolate operator input or child output."""


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure()


def parser():
    root = QuietParser(description=__doc__)
    actions = root.add_subparsers(dest="action", required=True)
    origin = actions.add_parser("origin")
    origin.add_argument("--binary", default="zedhub-controller")
    for name in ("cert-dir", "db", "pepper-file", "controller-id"):
        origin.add_argument("--" + name, required=True)
    bundle = actions.add_parser("bundle")
    bundle.add_argument("--hostname", required=True)
    bundle.add_argument("--output", required=True)
    enroll = actions.add_parser("enroll")
    enroll.add_argument("--binary", default="zedhub")
    for name in ("hostname", "namespace", "socket", "network", "preauth-key-file"):
        enroll.add_argument("--" + name, required=True)
    observe = actions.add_parser("observe")
    observe.add_argument("--binary", default="zhlab-streamprobe")
    observe.add_argument("--config", required=True)
    observe.add_argument("--duration", required=True)
    for action in (origin, bundle, enroll, observe):
        action.add_argument("--dry-run", action="store_true")
    return root


def hostname(value):
    # ADR-113: this helper accepts a bare DNS name only, never URLs or secrets.
    if not value.isascii() or len(value) > 253 or "." not in value:
        raise Failure()
    if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
           for part in value.split(".")):
        raise Failure()
    return value.lower()


def command(opts):
    if opts.action == "origin":
        directory = Path(opts.cert_dir)
        return [opts.binary, "serve", "--listen", "127.0.0.1:9999",
                "--db", opts.db, "--controller-id", opts.controller_id,
                "--pepper-file", opts.pepper_file,
                "--tls-cert", str(directory / "controller.pem"),
                "--tls-key", str(directory / "controller.key"),
                "--source-attribution", "none"]
    if opts.action == "enroll":
        host = hostname(opts.hostname)
        # ADR-119/shared-VM: the daemon must already run inside this namespace.
        if not re.fullmatch(r"zhlab-[A-Za-z0-9_-]{1,40}", opts.namespace):
            raise Failure()
        return ["ip", "netns", "exec", opts.namespace, opts.binary, "up",
                "--socket", opts.socket, "--controller", host,
                "--network", opts.network, "--preauth-key-file", opts.preauth_key_file]
    if opts.action == "observe":
        if not re.fullmatch(r"[1-9][0-9]{0,4}[smh]", opts.duration):
            raise Failure()
        return [opts.binary, "--config", opts.config, "--duration", opts.duration]
    hostname(opts.hostname)
    return None


def clean_environment():
    env = os.environ.copy()
    # AB-21: unrelated connector credentials and TLS key logging never propagate.
    for name in ("TUNNEL_TOKEN", "SSLKEYLOGFILE"):
        env.pop(name, None)
    return env


def bounded(argv, data=None, timeout=TIMEOUT):
    # ADR-119: bound child output at the OS boundary, including a hostile chain.
    # Files are anonymous/owner-only, contain public certs only, and are removed.
    import resource

    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_CAPTURE, MAX_CAPTURE))

    with tempfile.TemporaryFile() as output:
        result = subprocess.run(argv, input=data if data is not None else b"",
                                stdout=output, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False, preexec_fn=limits,
                                env=clean_environment())
        if result.returncode != 0 or output.tell() >= MAX_CAPTURE:
            raise Failure()
        output.seek(0)
        return output.read(MAX_CAPTURE)


def presented_bundle(host):
    openssl = shutil.which("openssl")
    if openssl is None:
        raise Failure()
    # ADR-102/119: normal system trust authenticates retrieval; only certificates
    # actually presented by the edge can enter the output. Never copy its store.
    captured = bounded([openssl, "s_client", "-connect", host + ":443",
                        "-servername", host, "-verify_hostname", host,
                        "-verify_return_error", "-tls1_3", "-showcerts"])
    certs = re.findall(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----", captured)
    if not certs or len(certs) > 16:
        raise Failure()
    selected = []
    for cert in certs:
        cert = cert.replace(b"\r\n", b"\n") + b"\n"
        if len(cert) > MAX_BUNDLE:
            raise Failure()
        details = bounded([openssl, "x509", "-noout", "-ext", "basicConstraints"], cert)
        if b"CA:TRUE" in details and cert not in selected:
            selected.append(cert)
    bundle = b"".join(selected)
    if not bundle or len(bundle) > MAX_BUNDLE:
        raise Failure()
    # Go's explicit trust pool may use a presented intermediate as trust anchor.
    # Prove that exact candidate validates the current leaf before publishing.
    with tempfile.TemporaryDirectory(prefix="zhlab-chain-") as folder:
        ca = Path(folder) / "ca.pem"
        leaf = Path(folder) / "leaf.pem"
        ca.write_bytes(bundle)
        leaf.write_bytes(certs[0] + b"\n")
        bounded([openssl, "verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
                 "-trusted", str(ca), "-partial_chain", "-purpose", "sslserver",
                 "-verify_hostname", host, str(leaf)])
    return bundle


def publish_bundle(path, content):
    if not content or len(content) > MAX_BUNDLE:
        raise Failure()
    # ADR-102: refuse replacement/symlinks; root execution gives root ownership.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(content)
            target.flush()
            os.fsync(target.fileno())
    except BaseException:
        os.unlink(path)
        raise


def main(args=None):
    try:
        opts = parser().parse_args(args)
        argv = command(opts)
        if opts.dry_run:
            print("experiment: dry run; inputs checked; no files, process or network changed")
            return 0
        if sys.platform != "linux" or os.geteuid() != 0:
            raise Failure()
        if opts.action == "bundle":
            publish_bundle(opts.output, presented_bundle(hostname(opts.hostname)))
            print("experiment: presented CA bundle written; configure agent caFile before enrollment")
        elif opts.action == "enroll":
            bounded(argv, timeout=65)  # ADR-110: 60 s operation plus tool margin.
            print("experiment: enrollment/up command exited 0; inspect agent evidence separately")
        else:
            binary = shutil.which(argv[0])
            if binary is None:
                raise Failure()
            # P1-14: replace this process; terminal signals go to the owned child,
            # with no background worker, kill-by-name, or hidden restart loop.
            os.execve(binary, argv, clean_environment())
        return 0
    except (Failure, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
        print("experiment: refused or failed; review ADR-119 checklist", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
