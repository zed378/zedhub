"""U223/AB-21: offline entry-point refusal and redacted plan (Linux Bash)."""
import os
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'requires Linux Bash')
class RunnerBoundaryTests(unittest.TestCase):
    script = Path(__file__).with_name('run-p1-14.sh')
    canary = 'hostname-canary.example.test'

    def invoke(self, args=(), host=canary, duration='5m'):
        env = os.environ.copy()
        for name in ('P114_HOSTNAME', 'BASH_ENV', 'ENV', 'SHELLOPTS', 'BASHOPTS'):
            env.pop(name, None)
        if host is not None:
            env['P114_HOSTNAME'] = host
        env['P114_DURATION'] = duration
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

    def test_real_execution_remains_blocked(self):
        proc = self.invoke()
        self.assertEqual(proc.returncode, 1)
        self.assert_redacted(proc)


if __name__ == '__main__':
    unittest.main()
