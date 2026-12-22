"""Offline ADR-119/AB-21 tooling checks; no tunnel is contacted."""
import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import experiment


class ExperimentTests(unittest.TestCase):
    def test_AB21_children_never_inherit_the_hostname_or_credentials(self):
        inherited = {"P114_HOSTNAME": "test.example", "TUNNEL_TOKEN": "synthetic-canary",
                     "SSLKEYLOGFILE": "/unsafe/keylog", "PATH": "/bin"}
        with patch.dict(experiment.os.environ, inherited, clear=True):
            self.assertEqual(experiment.clean_environment(), {"PATH": "/bin"})

    def test_origin_is_fixed_loopback_without_client_auth_or_headers(self):
        args = experiment.parser().parse_args([
            "origin", "--cert-dir", "/secure", "--db", "/state/db",
            "--pepper-file", "/secure/pepper", "--controller-id", "test",
        ])
        command = experiment.command(args)
        self.assertIn("127.0.0.1:9999", command)
        self.assertIn(str(Path("/secure") / "controller.pem"), command)
        self.assertIn(str(Path("/secure") / "controller.key"), command)
        self.assertNotIn("--origin-mtls", command)
        self.assertNotIn("--cloudflare-overwrites-ip", command)
        self.assertEqual(command[command.index("--source-attribution") + 1], "none")

    def test_dry_runs_never_start_process_or_open_credentials(self):
        cases = [
            ["origin", "--cert-dir", "/secure", "--db", "/state/db",
             "--pepper-file", "/secure/pepper", "--controller-id", "test"],
            ["bundle", "--output", "/secure/ca.pem"],
            ["enroll", "--namespace", "zhlab-a",
             "--socket", "/secure/agent.sock", "--network", "test-network",
             "--preauth-key-file", "/secure/key"],
            ["observe", "--config", "/secure/agent.json", "--duration", "30m"],
        ]
        for args in cases:
            with self.subTest(action=args[0]), patch.object(experiment, "bounded") as run, \
                    patch.dict(experiment.os.environ, {"P114_HOSTNAME": "test.example"}), \
                    patch.object(experiment.os, "execve") as execute, \
                    patch.object(experiment, "publish_bundle") as publish:
                self.assertEqual(experiment.main(args + ["--dry-run"]), 0)
                run.assert_not_called()
                execute.assert_not_called()
                publish.assert_not_called()

    def test_observe_dry_run_enforces_probe_duration_limit(self):
        for duration, expected in (("24h", 0), ("25h", 1), ("1440m", 0),
                                   ("1441m", 1), ("86400s", 0), ("86401s", 1)):
            with self.subTest(duration=duration):
                self.assertEqual(experiment.main([
                    "observe", "--config", "/secure/agent.json", "--duration", duration, "--dry-run",
                ]), expected)

    def test_bad_inputs_are_not_echoed(self):
        for value in ("https://secret.example/x", "user:secret@example.com", "x\nsecret", "x" * 254):
            output = io.StringIO()
            with patch.object(experiment.os, "environ", {"P114_HOSTNAME": value}), \
                    contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
                self.assertEqual(experiment.main(["bundle", "--output", "unused", "--dry-run"]), 1)
            self.assertNotIn(value, output.getvalue())

    def test_missing_hostname_and_hostname_argument_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with patch.object(experiment.os, "environ", {}):
                self.assertEqual(experiment.main(["bundle", "--output", "unused", "--dry-run"]), 1)
            self.assertEqual(experiment.main([
                "bundle", "--hostname", "test.example", "--output", "unused", "--dry-run"]), 1)

    def test_AB21_hostname_never_enters_process_arguments(self):
        # Any local user can read process arguments while the experiment runs.
        leaf = b"-----BEGIN CERTIFICATE-----\nbGVhZg==\n-----END CERTIFICATE-----\n"
        with patch.object(experiment.shutil, "which", return_value="openssl"), \
                patch.object(experiment, "bounded", side_effect=[leaf, b"CA:TRUE", b"verified"]) as run:
            experiment.presented_bundle("hostname-canary.example")
        self.assertEqual(run.call_args_list[0].args[1], b"hostname-canary.example")
        for call in run.call_args_list:
            self.assertNotIn("hostname-canary", " ".join(call.args[0]))
        opts = experiment.parser().parse_args([
            "enroll", "--namespace", "zhlab-a", "--socket", "/secure/agent.sock",
            "--network", "test-network", "--preauth-key-file", "/secure/key"])
        self.assertNotIn("--controller", experiment.command(opts))

    def test_presented_chain_requires_tls13_and_verification(self):
        # The defaults of create_default_context verify the chain and hostname.
        source = experiment.PRESENTED_CHAIN
        compile(source, "chain", "exec")
        for required in ("ssl.create_default_context()", "TLSVersion.TLSv1_3", "server_hostname=host"):
            self.assertIn(required, source)
        for forbidden in ("CERT_NONE", "check_hostname", "_create_unverified_context"):
            self.assertNotIn(forbidden, source)

    def test_source_attribution_override_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(experiment.main([
                "origin", "--cert-dir", "/secure", "--db", "/db",
                "--pepper-file", "/pepper", "--controller-id", "test",
                "--cloudflare-overwrites-ip", "--dry-run",
            ]), 1)

    def test_bundle_only_contains_presented_ca_certificates(self):
        leaf = b"-----BEGIN CERTIFICATE-----\nbGVhZg==\n-----END CERTIFICATE-----\n"
        ca = b"-----BEGIN CERTIFICATE-----\nY2E=\n-----END CERTIFICATE-----\n"
        with patch.object(experiment, "bounded", side_effect=[
            b"metadata\n" + leaf + ca + ca, b"CA:FALSE", b"CA:TRUE", b"CA:TRUE", b"verified",
        ]) as run:
            self.assertEqual(experiment.presented_bundle("test.example"), ca)
        with patch.object(experiment, "bounded", return_value=b"no certificates"):
            with self.assertRaises(experiment.Failure):
                experiment.presented_bundle("test.example")

    def test_bundle_size_and_existing_file_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "ca.pem"
            for content in (b"", b"x" * 65537):
                with self.assertRaises(experiment.Failure):
                    experiment.publish_bundle(target, content)
            self.assertFalse(target.exists())
            target.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                experiment.publish_bundle(target, b"new")
            self.assertEqual(target.read_bytes(), b"existing")

    def test_enrollment_discards_child_output_without_capture_files(self):
        # AB-21: a failing CLI may emit credentials; never spool its output.
        with patch.object(experiment.sys, "platform", "linux"), \
                patch.object(experiment.os, "geteuid", return_value=0, create=True), \
                patch.object(experiment.subprocess, "run") as run, \
                patch.object(experiment, "bounded") as capture:
            run.return_value.returncode = 0
            self.assertEqual(experiment.main([
                "enroll", "--namespace", "zhlab-a",
                "--socket", "/secure/agent.sock", "--network", "test-network",
                "--preauth-key-file", "/secure/key",
            ]), 0)
            capture.assert_not_called()
            self.assertEqual(run.call_args.kwargs["stdout"], experiment.subprocess.DEVNULL)
            self.assertEqual(run.call_args.kwargs["stderr"], experiment.subprocess.DEVNULL)
            self.assertEqual(run.call_args.kwargs["timeout"], 65)

    def test_enrollment_failure_and_timeout_are_sanitized(self):
        # AB-21: exception text can include the hostname and arbitrary argv.
        for failure in (None, subprocess.TimeoutExpired("synthetic-canary", 65)):
            out = io.StringIO()
            with patch.object(experiment.sys, "platform", "linux"), \
                    patch.object(experiment.os, "geteuid", return_value=0, create=True), \
                    patch.object(experiment.subprocess, "run", side_effect=failure) as run, \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                run.return_value.returncode = 1
                self.assertEqual(experiment.main([
                    "enroll", "--namespace", "zhlab-a",
                    "--socket", "/secure/agent.sock", "--network", "test-network",
                    "--preauth-key-file", "/secure/key",
                ]), 1)
            self.assertEqual(out.getvalue(), "experiment: refused or failed; review ADR-119 checklist\n")

    def test_capture_never_spools_raw_child_output(self):
        # AB-21: s_client metadata includes the supplied hostname. Keep raw
        # output in bounded memory; only selected public certificates use files.
        from unittest.mock import MagicMock
        child = MagicMock()
        child.stdout.fileno.return_value = 10
        child.wait.return_value = 0
        ready = MagicMock()
        ready.fileobj = child.stdout
        with patch.object(experiment.subprocess, "Popen", return_value=child), \
                patch.object(experiment.tempfile, "TemporaryFile", side_effect=AssertionError("disk capture")), \
                patch("selectors.DefaultSelector") as selector, \
                patch.object(os, "set_blocking"), \
                patch.object(os, "read", side_effect=[b"public-output", b""]):
            selector.return_value.__enter__.return_value.select.return_value = [(ready, 1)]
            self.assertEqual(experiment.bounded(["openssl"]), b"public-output")

    def test_capture_overflow_and_timeout_reap_child(self):
        from unittest.mock import MagicMock
        for overflow in (True, False):
            child = MagicMock()
            child.stdout.fileno.return_value = 10
            child.poll.return_value = None
            ready = MagicMock()
            ready.fileobj = child.stdout
            with patch.object(experiment.subprocess, "Popen", return_value=child), \
                    patch("selectors.DefaultSelector") as selector, \
                    patch.object(os, "set_blocking"), \
                    patch.object(os, "read", return_value=b"x" * experiment.MAX_CAPTURE), \
                    patch.object(experiment.time, "monotonic", side_effect=[0, 0, 21]):
                selector.return_value.__enter__.return_value.select.return_value = [(ready, 1)] if overflow else []
                with self.assertRaises(experiment.Failure):
                    experiment.bounded(["openssl"])
                child.kill.assert_called_once()
                child.wait.assert_called_once_with(timeout=experiment.TIMEOUT)
                child.stdout.close.assert_called_once()

    def test_capture_closes_both_pipes_when_cleanup_fails(self):
        for failure in (OSError(), subprocess.TimeoutExpired("openssl", experiment.TIMEOUT)):
            with self.subTest(failure=type(failure)), patch.object(experiment.subprocess, "Popen") as start, \
                    patch("selectors.DefaultSelector", side_effect=experiment.Failure):
                child = start.return_value
                child.poll.return_value = None
                if isinstance(failure, OSError):
                    child.kill.side_effect = failure
                else:
                    child.wait.side_effect = failure
                with self.assertRaises(type(failure)):
                    experiment.bounded(["openssl"], b"input")
                child.stdout.close.assert_called_once()
                child.stdin.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
