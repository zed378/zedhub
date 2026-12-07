"""U232/AB-21: offline boundaries and fixed-only evidence (Linux Bash)."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'requires Linux Bash')
class RunnerBoundaryTests(unittest.TestCase):
    script = Path(__file__).with_name('run-p1-14.sh')
    canary = 'hostname-canary.example.test'

    def invoke(self, args=(), host=canary, duration='5m', idle=None, verify=None):
        env = os.environ.copy()
        for name in ('P114_HOSTNAME', 'P114_IDLE', 'P114_VERIFY', 'BASH_ENV', 'ENV', 'SHELLOPTS', 'BASHOPTS'):
            env.pop(name, None)
        if host is not None:
            env['P114_HOSTNAME'] = host
        env['P114_DURATION'] = duration
        if idle is not None:
            env['P114_IDLE'] = idle
        if verify is not None:
            env['P114_VERIFY'] = verify
        return subprocess.run(['bash', str(self.script), *args], env=env,
                              capture_output=True, timeout=10, check=False)

    def assert_redacted(self, proc):
        self.assertNotIn(self.canary.encode(), proc.stdout + proc.stderr)

    def test_AB21_dry_plan_or_root_refusal(self):
        proc = self.invoke(['--dry-run'])
        self.assert_redacted(proc)
        if os.geteuid() == 0:
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(b'<redacted>', proc.stdout)
            self.assertIn(b'no files or network changes', proc.stdout)
        else:
            self.assertEqual(proc.returncode, 1)

    def test_AB21_token_arguments_are_never_echoed(self):
        for args in (['--token-file', '/etc/cloudflared/canary-token'],
                     ['--token=canary-token'], ['canary-token'],
                     ['--dry-run', 'canary-token']):
            with self.subTest(args=args):
                proc = self.invoke(args)
                self.assertEqual(proc.returncode, 1)
                self.assertNotIn(b'canary-token', proc.stdout + proc.stderr)
                self.assert_redacted(proc)

    def test_missing_or_malformed_hostname_refused(self):
        for host in (None, '', 'https://hostname-canary.example.test', 'bad\nhost.test'):
            with self.subTest(host=host):
                proc = self.invoke(['--dry-run'], host=host)
                self.assertEqual(proc.returncode, 1)
                self.assert_redacted(proc)

    def test_invalid_duration_refused(self):
        for duration in ('0s', '1s', '59s', '25h', '1m; echo canary-token'):
            with self.subTest(duration=duration):
                proc = self.invoke(['--dry-run'], duration=duration)
                self.assertEqual(proc.returncode, 1)
                self.assertNotIn(b'canary-token', proc.stdout + proc.stderr)
                self.assert_redacted(proc)

    def test_idle_mode_is_opt_in_and_rejects_other_values(self):
        proc = self.invoke(['--dry-run'], idle='1')
        self.assert_redacted(proc)
        if os.geteuid() == 0:
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(b'P114_IDLE=1', proc.stdout)
            self.assertIn(b'idle_window=true', proc.stdout)
        else:
            self.assertEqual(proc.returncode, 1)
        for value in ('true', '2', 'yes'):
            with self.subTest(value=value):
                proc = self.invoke(['--dry-run'], idle=value)
                self.assertEqual(proc.returncode, 1)
                self.assert_redacted(proc)

    def test_missing_binaries_refused_without_hostname(self):
        env = os.environ.copy()
        env.update(P114_HOSTNAME=self.canary, P114_BIN_DIR='/nonexistent/zhlab-binaries')
        env.pop('BASH_ENV', None)
        proc = subprocess.run(['bash', str(self.script)], env=env,
                              capture_output=True, timeout=10, check=False)
        self.assertEqual(proc.returncode, 1)
        self.assert_redacted(proc)

    def test_verify_mode_plan(self):
        proc = self.invoke(['--dry-run'], verify='1')
        self.assert_redacted(proc)
        if os.geteuid() == 0:
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(b'update_delivery=verified', proc.stdout)
        else:
            self.assertEqual(proc.returncode, 1)

    def test_verify_and_idle_are_mutually_exclusive(self):
        proc = self.invoke(['--dry-run'], idle='1', verify='1')
        self.assertEqual(proc.returncode, 1)
        self.assert_redacted(proc)

    def test_verify_invalid_values_refused(self):
        for value in ('true', '2', 'yes', 'canary-token'):
            with self.subTest(value=value):
                proc = self.invoke(['--dry-run'], verify=value)
                self.assertEqual(proc.returncode, 1)
                self.assertNotIn(b'canary-token', proc.stdout + proc.stderr)
                self.assert_redacted(proc)

    def test_idle_evidence_requires_successful_probe(self):
        # P1-14/AB-21: execute the exact runner tail with a controlled child.
        source = self.script.read_text(encoding='utf-8')
        tail = source.split('  # Without P114_VERIFY', 1)[1].split('\n}\nrun_experiment', 1)[0]
        tail = tail[tail.index('\n'):]
        for status in (0, 1):
            with self.subTest(status=status):
                command = ('set -eu\nfail() { exit 1; }\n'
                           'result() { printf "%s\\n" "$1"; }\n'
                           'idle=1\nverify=0\n' +
                           f'(exit {status}) &\nprobe_pid=$!\n' + tail)
                proc = subprocess.run(['bash', '-c', command], capture_output=True,
                                      timeout=10, check=False)
                self.assertEqual(proc.returncode, status, proc.stderr)
                self.assertEqual(b'idle_window=true' in proc.stdout, status == 0)

    def test_AB21_fake_evidence_tree_excludes_hostname(self):
        # Exercise the runner's exact evidence writer without any live process,
        # namespace, credential or network. A contaminating write must fail closed.
        source = self.script.read_text(encoding='utf-8')
        writer = source.split('# BEGIN FIXED EVIDENCE\n', 1)[1].split(
            '# END FIXED EVIDENCE', 1)[0]
        with tempfile.TemporaryDirectory(prefix='zhlab-evidence-test-') as folder:
            env = os.environ.copy()
            env.update(P114_HOSTNAME=self.canary, EVIDENCE_TEST_DIR=folder)
            env.pop('BASH_ENV', None)
            command = ('set -eu\nevidence="$EVIDENCE_TEST_DIR"\n' + writer +
                       '\nresult "stream=observed"\nresult "update_delivery=not_verified"\n'
                       'result "$P114_HOSTNAME" && exit 2\n'
                       'grep -riF -f <(printf "%s\\n" "$P114_HOSTNAME") -- "$evidence" '
                       '>/dev/null 2>&1 && exit 3\nexit 0\n')
            proc = subprocess.run(['bash', '-c', command], env=env,
                                  capture_output=True, timeout=10, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assert_redacted(proc)
            for path in Path(folder).rglob('*'):
                if path.is_file():
                    self.assertNotIn(self.canary.encode(), path.read_bytes())


if __name__ == '__main__':
    unittest.main()
