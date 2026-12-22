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
    direct = script.with_name('run-p1-14-direct.sh')

    def fragment(self, command):
        return subprocess.run(['bash', '-c', command], env={'PATH': os.defpath},
                              capture_output=True, timeout=10, check=False)

    def test_direct_collision_preserves_existing_objects(self):
        source = self.direct.read_text(encoding='utf-8')
        setup = source[source.index('\nwork='):source.index('\nprintf ', source.index('ip netns add'))]
        for collision in ('namespace', 'directory'):
            with self.subTest(collision=collision):
                proc = self.fragment(f'collision={collision}\n' + '''
set -eu
fail() { exit 1; }
mktemp() { echo /tmp/zhlab-test.fake; }
chmod() { :; }
ip() { if [[ $2 == add ]]; then [[ $collision != namespace ]]; else echo deleted; fi; }
mkdir() { [[ $1 == -p ]]; }
rm() { echo "$*"; }
rmdir() { echo "$*"; }
''' + setup)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertNotIn(b'/etc/netns', proc.stdout)
                self.assertEqual(b'deleted' in proc.stdout, collision == 'directory')
                self.assertIn(b'/tmp/zhlab-test.fake', proc.stdout)

    def test_direct_failed_tempdir_stops_setup_and_disables_trace(self):
        source = self.direct.read_text(encoding='utf-8')
        flags = source[:source.index('fail()')]
        setup = source[source.index('\nwork='):source.index('\nip netns add')]
        proc = self.fragment('set -x\n' + flags + '''
fail() { exit 1; }
key=trace-canary
mktemp() { return 1; }
chmod() { echo continued; }
rm() { :; }
rmdir() { :; }
ip() { :; }
''' + setup)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn(b'continued', proc.stdout)
        self.assertNotIn(b'trace-canary', proc.stderr)

    def test_namespace_identity_requires_successful_lookup(self):
        source = self.script.read_text(encoding='utf-8')
        guard = source[source.index('  # Refuse a supplied'):source.index('  mkdir -m 700 "$work/db"')]
        for lookup in ('return 1', 'echo 42', 'echo 43; return 1', 'echo 43'):
            with self.subTest(lookup=lookup):
                proc = self.fragment('set -eu\nns=zhlab-test\nfail() { exit 1; }\n'
                                     'stat() { echo 42; }\nip() { ' + lookup + '; }\n' + guard)
                self.assertEqual(proc.returncode == 0, lookup == 'echo 43')

    def test_cleanup_failure_cannot_pass_or_mask_interrupt(self):
        source = self.script.read_text(encoding='utf-8')
        cleanup = source[source.index('  cleanup()'):source.index('  work=$(mktemp')]
        for status in (0, 130, 143):
            with self.subTest(status=status):
                proc = self.fragment('''
exec 3>&1
own_ns=0 own_dns=0 before= work= evidence=fake
stop_owned() { [[ $status == 0 ]]; }
result() { [[ $1 != orchestration=completed ]]; }
''' + f'status={status}\n' + cleanup + f'exit {status}\n')
                self.assertEqual(proc.returncode, status or 1, proc.stderr)
                self.assertEqual(proc.stdout, b'p1-14: FAIL\n')

    def test_direct_cleanup_failure_suppresses_pass(self):
        source = self.direct.read_text(encoding='utf-8')
        setup = source[source.index('\nwork='):source.index('\nprintf ', source.index('ip netns add'))]
        tail = source[source.index('if wait "$probe_pid"'):]
        proc = self.fragment('''
set -eu
fail() { exit 1; }
mktemp() { echo /tmp/zhlab-test.fake; }
chmod() { :; }
ip() { [[ $2 == add ]]; }
mkdir() { :; }
rm() { echo removed; }
rmdir() { :; }
''' + setup + '\nstarted=0\ntrue &\nprobe_pid=$!\n' + tail)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertNotIn(b'PASS', proc.stdout)
        self.assertIn(b'removed', proc.stdout)

    def test_direct_daemon_failure_stops_enrollment(self):
        source = self.direct.read_text(encoding='utf-8')
        helpers = source[source.index('\nwork='):source.index('\nip netns add')]
        stop = source.split('|| fail enroll\n')[1].split('\ndone')[0]
        proc = self.fragment('''
set -eu
fail() { exit 1; }
mktemp() { echo /tmp/zhlab-test.fake; }
chmod() { :; }
ip() { :; }
rm() { :; }
rmdir() { :; }
kill() { [[ $1 == -TERM ]]; }
wait() { return 7; }
''' + helpers + '\ndaemon_pid=42\n' + stop + '\necho continued\n')
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn(b'continued', proc.stdout)

    def test_failed_slirp_lookups_never_confirm_entry(self):
        source = self.script.read_text(encoding='utf-8')
        guard = source.split('    # Do not hand slirp', 1)[1].split('    # Initial slirp', 1)[0]
        proc = self.fragment('set -eu\nnet_pid=42 ns=zhlab-test\nfail() { exit 1; }\n'
                             'stat() { return 1; }\nkill() { :; }\nsleep() { :; }\n' +
                             guard[guard.index('\n'):])
        self.assertNotEqual(proc.returncode, 0)

    def test_probe_watchdog_covers_startup_and_observation(self):
        for script in (self.script, self.direct):
            source = script.read_text(encoding='utf-8')
            launch = source[:source.index('probe_pid=$!')].rstrip()
            launch = launch[launch.rindex('\n', 0, launch.rindex('ip netns exec')):]
            for duration, seconds in [('60s', 60), ('5m', 300), ('24h', 86400)]:
                with self.subTest(script=script, duration=duration):
                    helper = source[source.index('probe_limit() {'):source.index(launch)]
                    proc = self.fragment('''
set -eu
exec 3>&1
ns=zhlab-test bin=fake script_dir=fake work=fake signal_args=()
ip() { exit 0; }
timeout() { echo "$*" >&3; exit 124; }
''' + f'duration={duration}\n' + helper + launch + '\nwait "$!"\n')
                    self.assertEqual(proc.returncode, 124, proc.stderr)
                    self.assertIn(f'{2 * seconds + 36}s ip netns exec'.encode(), proc.stdout)
                    self.assertIn(f'--duration {duration}'.encode(), proc.stdout)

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

    def test_AB21_hostname_is_never_a_process_argument(self):
        # Any local user can read process arguments while the run is active. The
        # shell may expand the variable only for builtins and here-documents.
        for number, line in enumerate(self.script.read_text(encoding='utf-8').splitlines(), 1):
            if '$P114_HOSTNAME' in line or '${P114_HOSTNAME' in line:
                self.assertRegex(line.strip(), r'^(\[\[ |.*<\(printf )', f'line {number}')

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

    def test_ADR119_signal_during_creation_keeps_ownership(self):
        # A signal that arrives while an object is created must reach cleanup
        # with the ownership flags set, or the object stays on the shared VM.
        for script in (self.script, self.script.with_name('run-p1-14-direct.sh')):
            block = script.read_text(encoding='utf-8').split('# BEGIN OWNED OBJECTS\n', 1)[1].split(
                '# END OWNED OBJECTS', 1)[0]
            for victim in ('ip', 'mkdir'):
                with self.subTest(script=script.name, victim=victim):
                    stubs = 'ip() { :; }\nmkdir() { :; }\n' + victim + '() { kill -TERM "$$"; }\n'
                    command = ('set -eu\nfail() { exit 9; }\nns=zhlab-test own_ns=0 own_dns=0 own_hosts=0\n'
                               "trap 'echo \"$own_ns$own_dns$own_hosts\"' EXIT\n"
                               "trap 'exit 143' TERM\n" + stubs +
                               'run() {\n' + block + '}\nrun\necho reached-end\n')
                    proc = subprocess.run(['bash', '-c', command], capture_output=True,
                                          timeout=10, check=False)
                    self.assertEqual(proc.returncode, 143, proc.stderr)
                    self.assertIn(proc.stdout.strip(), (b'110', b'101'))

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
