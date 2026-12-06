"""Offline AB-21 checks for P1-14 tunnel credential handling."""
import contextlib
import io
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

import tunnel


class TunnelTests(unittest.TestCase):
    def test_world_readable_token_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            name = os.path.join(directory, "credential")
            with open(name, "w", encoding="ascii") as target:
                target.write("synthetic-canary")
            with patch.object(tunnel, "safe_mode", return_value=False):
                with self.assertRaises(tunnel.Failure):
                    tunnel.read_token(name, {})

    def test_file_bound_and_controls(self):
        for value in ("", "a\nb", "a\x00b", "x" * (tunnel.MAX_TOKEN + 1)):
            with self.assertRaises(tunnel.Failure):
                tunnel.read_token(None, {"TUNNEL_TOKEN": value})

    def test_owner_only_mode(self):
        self.assertTrue(tunnel.safe_mode(stat.S_IFREG | 0o600, 7, 7))
        for mode in (0o604, 0o640, 0o666):
            self.assertFalse(tunnel.safe_mode(stat.S_IFREG | mode, 7, 7))
        self.assertFalse(tunnel.safe_mode(stat.S_IFREG | 0o600, 8, 7))

    def test_token_never_in_argv_or_output(self):
        canary = "synthetic-secret-canary"
        calls = []

        def child(args, **kwargs):
            calls.append((args, kwargs))
            return type("Result", (), {"wait": lambda self: 1, "poll": lambda self: 1})()

        out = io.StringIO()
        with patch.dict(os.environ, {"TUNNEL_TOKEN": canary, "SSLKEYLOGFILE": "/unsafe/keylog"}, clear=True), \
                patch.object(tunnel.shutil, "which", return_value="/fake/cloudflared"), \
                patch.object(tunnel.sys, "platform", "linux"), \
                patch.object(tunnel.subprocess, "Popen", side_effect=child), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(tunnel.main(["--origin-mtls-verified"]), 1)
        self.assertNotIn(canary, out.getvalue())
        self.assertNotIn(canary, repr(calls[0][0]))
        self.assertEqual(calls[0][1]["env"]["TUNNEL_TOKEN"], canary)
        self.assertNotIn("SSLKEYLOGFILE", calls[0][1]["env"])
        self.assertEqual(calls[0][1]["stdout"], tunnel.subprocess.DEVNULL)
        self.assertEqual(calls[0][1]["stderr"], tunnel.subprocess.DEVNULL)

    def test_dry_run_never_starts_child(self):
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(tunnel.shutil, "which", return_value="/fake/cloudflared"), \
                patch.object(tunnel.subprocess, "Popen") as child:
            self.assertEqual(tunnel.main(["--dry-run"]), 0)
            child.assert_not_called()

    def test_missing_attestation_never_starts_child(self):
        with patch.object(tunnel.subprocess, "Popen") as child:
            self.assertEqual(tunnel.main([]), 1)
            child.assert_not_called()


if __name__ == "__main__":
    unittest.main()
