#!/usr/bin/env python3
"""ADR-119 owner-run experiment; no cloudflared token or network configuration."""
import argparse
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

MAX_BUNDLE = 64 * 1024  # ADR-102.
MAX_CAPTURE = 128 * 1024  # Initial tool capture bound, not a protocol limit.
TIMEOUT = 20  # Initial subprocess/network timeout in seconds.

# AB-21: the hostname arrives on stdin because every local user can read process
# arguments. Handshake verification uses system trust and the hostname; only the
# certificates the edge presented are printed. Needs Python 3.13 or later.
PRESENTED_CHAIN = """
import socket, ssl, sys
host = sys.stdin.read()
context = ssl.create_default_context()
context.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection((host, 443), timeout=20) as raw:
    with context.wrap_socket(raw, server_hostname=host) as tls:
        for der in tls.get_unverified_chain():
            sys.stdout.write(ssl.DER_cert_to_PEM_cert(der))
"""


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
    bundle.add_argument("--output", required=True)
    enroll = actions.add_parser("enroll")
    enroll.add_argument("--binary", default="zedhub")
    for name in ("namespace", "socket", "network", "preauth-key-file"):
        enroll.add_argument("--" + name, required=True)
    observe = actions.add_parser("observe")
    observe.add_argument("--binary", default="zhlab-streamprobe")
    observe.add_argument("--config", required=True)
    observe.add_argument("--duration", required=True)
    observe.add_argument("--signal-file")
    for action in (origin, bundle, enroll, observe):
        action.add_argument("--dry-run", action="store_true")
    return root


def hostname():
    # ADR-113: this helper accepts a bare DNS name only, never URLs or secrets.
    # AB-21: only root and the owner can read a process environment.
    value = os.environ.get("P114_HOSTNAME", "")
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
        # ADR-119/shared-VM: the daemon must already run inside this namespace.
        if not re.fullmatch(r"zhlab-[A-Za-z0-9_-]{1,40}", opts.namespace):
            raise Failure()
        # AB-21: the controller address comes from controllerURL in the protected
        # agent.json; `--controller` would show the hostname to local users.
        return ["ip", "netns", "exec", opts.namespace, opts.binary, "up",
                "--socket", opts.socket,
                "--network", opts.network, "--preauth-key-file", opts.preauth_key_file]
    if opts.action == "observe":
        if not re.fullmatch(r"[1-9][0-9]{0,4}[smh]", opts.duration):
            raise Failure()
        if int(opts.duration[:-1]) > {"s": 86400, "m": 1440, "h": 24}[opts.duration[-1]]:
            raise Failure()
        argv = [opts.binary, "--config", opts.config, "--duration", opts.duration]
        if opts.signal_file:
            argv += ["--signal-file", opts.signal_file]
        return argv
    hostname()
    return None


def clean_environment():
    env = os.environ.copy()
    # AB-21: connector credentials, TLS key logging and the public hostname never
    # propagate; children that need the hostname get it in a file or on stdin.
    for name in ("TUNNEL_TOKEN", "SSLKEYLOGFILE", "P114_HOSTNAME"):
        env.pop(name, None)
    return env


def bounded(argv, data=None, timeout=TIMEOUT):
    # AB-21/ADR-119: raw child output can contain the hostname. Keep it
    # in bounded memory; multiplex both pipes so input/output cannot deadlock.
    pending = memoryview(data or b"")
    if len(pending) > MAX_CAPTURE:
        raise Failure()
    deadline = time.monotonic() + timeout
    output = bytearray()
    child = subprocess.Popen(argv, stdin=subprocess.PIPE if pending else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             bufsize=0, env=clean_environment())
    try:
        with selectors.DefaultSelector() as ready:
            os.set_blocking(child.stdout.fileno(), False)
            ready.register(child.stdout, selectors.EVENT_READ)
            if pending:
                os.set_blocking(child.stdin.fileno(), False)
                ready.register(child.stdin, selectors.EVENT_WRITE)
            reading = True
            while reading or pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Failure()
                for key, _ in ready.select(remaining):
                    if key.fileobj is child.stdin:
                        written = os.write(child.stdin.fileno(), pending[:4096])
                        pending = pending[written:]
                        if not pending:
                            ready.unregister(child.stdin)
                            child.stdin.close()
                    else:
                        chunk = os.read(child.stdout.fileno(), min(4096, MAX_CAPTURE - len(output)))
                        if not chunk:
                            ready.unregister(child.stdout)
                            reading = False
                        output.extend(chunk)
                        if len(output) >= MAX_CAPTURE:
                            raise Failure()
            if child.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                raise Failure()
        return bytes(output)
    finally:
        try:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=TIMEOUT)
        finally:
            try:
                child.stdout.close()
            finally:
                if child.stdin is not None:
                    child.stdin.close()


def presented_bundle(host):
    openssl = shutil.which("openssl")
    if openssl is None:
        raise Failure()
    # ADR-102/119: normal system trust authenticates retrieval; only certificates
    # actually presented by the edge can enter the output. Never copy its store.
    captured = bounded([sys.executable, "-I", "-c", PRESENTED_CHAIN], host.encode("ascii"))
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
    # The handshake above already matched this leaf to the hostname.
    with tempfile.TemporaryDirectory(prefix="zhlab-chain-") as folder:
        ca = Path(folder) / "ca.pem"
        leaf = Path(folder) / "leaf.pem"
        ca.write_bytes(bundle)
        leaf.write_bytes(certs[0] + b"\n")
        bounded([openssl, "verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
                 "-trusted", str(ca), "-partial_chain", "-purpose", "sslserver",
                 str(leaf)])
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
            publish_bundle(opts.output, presented_bundle(hostname()))
            print("experiment: presented CA bundle written; configure agent caFile before enrollment")
        elif opts.action == "enroll":
            # AB-21: discard CLI diagnostics at the OS boundary; they may hold
            # credentials and must never enter the public-certificate spool.
            result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=65, check=False, env=clean_environment())
            if result.returncode != 0:
                raise Failure()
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
