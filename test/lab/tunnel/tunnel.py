#!/usr/bin/env python3
"""P1-14 owner-run remote-managed tunnel launcher (ADR-085, AB-21)."""
import argparse
import os
import shutil
import signal
import stat
import subprocess
import sys

MAX_TOKEN = 16384  # Tool input bound; not a protocol or acceptance threshold.


class Failure(Exception):
    """A deliberately detail-free diagnostic boundary (AB-21)."""


def safe_mode(mode, owner, caller):
    return stat.S_ISREG(mode) and owner == caller and mode & 0o077 == 0


def read_token(path, environ):
    if path:
        # ADR-085: no credential copies or symlink-following reads.
        if sys.platform != "linux":
            raise Failure()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not safe_mode(info.st_mode, info.st_uid, os.geteuid()):
                raise Failure()
            if info.st_nlink != 1 or info.st_size > MAX_TOKEN:
                raise Failure()
            raw = source.read(MAX_TOKEN + 1)
        value = raw.decode("ascii").removesuffix("\n")
    else:
        value = environ.get("TUNNEL_TOKEN", "")
    if not value or len(value) > MAX_TOKEN or not value.isascii():
        raise Failure()
    if any(ord(ch) <= 32 or ord(ch) >= 127 for ch in value):
        raise Failure()
    return value


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        # AB-21: argparse normally repeats arbitrary command-line input.
        raise Failure()


def main(args=None):
    try:
        parser = QuietParser(description=__doc__)
        parser.add_argument("--token-file")
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--origin-mtls-verified", action="store_true")
        opts = parser.parse_args(args)
        if not opts.dry_run and not opts.origin_mtls_verified:
            raise Failure()
        binary = shutil.which("cloudflared")
        if binary is None:
            print("tunnel: cloudflared missing", file=sys.stderr)
            return 1
        # A dry run checks an optional credential but never requires one.
        value = None
        if opts.token_file or os.environ.get("TUNNEL_TOKEN") or not opts.dry_run:
            value = read_token(opts.token_file, os.environ)
        if opts.dry_run:
            print("tunnel: offline prerequisites checked; remote configuration unverified")
            return 0
        if sys.platform != "linux":
            raise Failure()
        child_env = os.environ.copy()
        # AB-21: never let inherited TLS diagnostics persist session secrets.
        child_env.pop("SSLKEYLOGFILE", None)
        child_env["TUNNEL_TOKEN"] = value
        # AB-21: neither raw cloudflared diagnostics nor argv may expose token.
        child = subprocess.Popen(
            [binary, "tunnel", "--no-autoupdate", "run"],
            env=child_env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        # P1-14: own and reap only this child, including parent-only SIGTERM.
        def interrupted(signum, frame):
            raise KeyboardInterrupt()
        old_term = signal.signal(signal.SIGTERM, interrupted)
        try:
            code = child.wait()
        finally:
            signal.signal(signal.SIGTERM, old_term)
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)  # Initial cleanup budget.
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        if code != 0:
            raise Failure()
        print("tunnel: connector stopped")
        return 0
    except (Failure, OSError, UnicodeError, ValueError, KeyboardInterrupt):
        print("tunnel: refused or connector failed; see preparation checklist", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
