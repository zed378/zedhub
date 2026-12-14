"""P1-13 offline checks for S4 shutdown and evidence handling."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name('s4.sh')
SOURCE = SCRIPT.read_text(encoding='utf-8')


def between(start, end):
    return SOURCE.split(start, 1)[1].split(end, 1)[0]


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and shutil.which('grep'),
                     'requires Bash and grep')
class S4EvidenceTests(unittest.TestCase):
    def check_block(self, body, setup='', *, success=False, output=None, **env):
        command = '''set -Eeuo pipefail
source "$(dirname -- "$1")/../lib/common.sh"
source "$1"
lab_die() { echo "$*" >&2; return 1; }
sleep() { :; }
''' + setup + '\nscenario() {\n' + body + '''
return 0
}
if scenario; then exit 0; else exit 1; fi
'''
        with tempfile.TemporaryDirectory() as directory:
            proc = subprocess.run(['bash', '-c', command, 's4-test', str(SCRIPT)],
                                  cwd=directory, env={**os.environ, **env}, text=True,
                                  capture_output=True, timeout=10, check=False)
        self.assertEqual(proc.returncode, 0 if success else 1, proc.stderr)
        if output is not None:
            self.assertEqual(proc.stdout, output)

    def check_stop(self, daemon, stuck):
        body = (between('add table inet zhlab_unrelated\n', '  rm -f -- "$ver_sock"')
                if daemon else 's4_stop_pid 42 || return 1')
        setup = '''
ver_daemon_pid=42
kill() { [[ $1 != -0 || $STUCK == yes ]]; }
wait() { echo waited >> calls; return "$STATUS"; }
drop_owned_pid() { cat calls; echo "dropped $1"; }
'''
        status = '137' if daemon else '0'
        reaped = 'waited\ndropped 42\n'
        self.check_block(body, setup, STATUS=status, STUCK='no', success=True, output=reaped)
        if stuck:
            self.check_block(body, setup, STATUS=status, STUCK='yes', output='')
        else:
            self.check_block(body, setup, STATUS='7', STUCK='no', output=reaped)

    def test_helper_exit_status(self):
        self.check_stop(False, False)

    def test_daemon_exit_status(self):
        self.check_stop(True, False)

    def test_helper_timeout(self):
        self.check_stop(False, True)

    def test_daemon_timeout(self):
        self.check_stop(True, True)

    def test_refused_version_readback(self):
        body = between('despite refused nftables version"\n',
                       '  lab_ns_exec "$s4e_ns" "$real_nft" list table')
        setup = '''
ver_dir=.
rc=1
printf '%s\\n' 'ARGS:--version' 'ARGS:-f -' 'STDIN:flush set inet zedhub_filter gate_open' "$EXTRA" > nft-calls.log
grep() {
  if [[ $EXTRA == error && $* == *-j* ]]; then return 2; fi
  command grep "$@"
}
'''
        self.check_block(body, setup, EXTRA='ARGS:-json', success=True)
        for extra in ('ARGS:-j list ruleset', 'ARGS:-j', 'ARGS:-a -j', 'error'):
            with self.subTest(extra=extra):
                self.check_block(body, setup, EXTRA=extra)

    def test_barrier_isolation(self):
        body = between('  local e2_attempt', '  stop_daemon_clean bar_daemon_pid')
        setup = '''
bar_fail=fail.trigger
s4e_ns=zhlab-test
[[ $CASE != pending ]] || : > "$bar_fail"
lab_ns_exec() { echo '2: zhlab-wg4b: <BROADCAST,MULTICAST> state DOWN'; }
grep() {
  if [[ $CASE == error ]]; then return 2; fi
  command grep "$@"
}
'''
        self.check_block(body, setup, CASE='consumed', success=True)
        for case in ('pending', 'error'):
            with self.subTest(case=case):
                self.check_block(body, setup, CASE=case)

    def test_both_counter_snapshots_required(self):
        body = between('  b_nft_after=$(s4_nft_status "$REACHABLE_B_NS" zhlab-wgb)\n',
                       '  # S4(e):')
        counters = dict(pre_frag_drops=0, in_filter_drops=1, echo_in_drops=2, echo_in_accepts=3)
        full = json.dumps(counters, separators=(',', ':'))
        self.check_block(body, b_nft_before=full, b_nft_after=full, success=True)
        for field in counters:
            missing = json.dumps({k: v for k, v in counters.items() if k != field},
                                 separators=(',', ':'))
            for before, after in ((missing, missing), (missing, full), (full, missing)):
                with self.subTest(field=field, before=before, after=after):
                    self.check_block(body, b_nft_before=before, b_nft_after=after)


if __name__ == '__main__':
    unittest.main()
