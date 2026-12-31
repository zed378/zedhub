"""P1-13 offline checks for S5 and S6 evidence handling. Stubs replace every host command."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and shutil.which('awk'),
                     'requires Linux Bash and awk')
class EvidenceTests(unittest.TestCase):
    def run_case(self, script, body, files=()):
        command = f'''set -Eeuo pipefail
source "{HERE}/../lib/common.sh"
source "{HERE}/{script}"
lab_die() {{ echo "$*" >&2; return 1; }}
assert_daemon_alive() {{ :; }}
sleep() {{ :; }}
OUTPUT_DIR=.
'''
        with tempfile.TemporaryDirectory(prefix='zhlab-qa ') as tmp:
            for name, text in files:
                Path(tmp, name).write_text(text, encoding='utf-8')
            return subprocess.run(['bash', '-c', command + body], cwd=tmp, text=True,
                                  capture_output=True, timeout=20, check=False)

    def expect(self, ok, proc):
        self.assertEqual(proc.returncode == 0, ok, proc.stdout + proc.stderr)

    def test_s5_empty_sets_need_a_listing(self):
        empty = 'table inet f {\n set peer4 {\n  type ipv4_addr\n }\n}'
        full = empty.replace('ipv4_addr', 'ipv4_addr\n  elements = { 100.64.0.2 }')
        for listing, ok in ((empty, True), (full, False), ('', False)):
            for check in ('assert_nft_sets_empty', 'wait_for_nft_sets_empty'):
                with self.subTest(listing=listing, check=check):
                    body = f"lab_ns_exec() {{ printf '%s\\n' '{listing}'; }}\n{check} zhlab-x S5 peer4\n"
                    self.expect(ok, self.run_case('s5.sh', body))

    def test_s5_set_scan_error_is_not_empty(self):
        body = "lab_ns_exec() { echo 'set peer4 { elements = { 100.64.0.2 } }'; }\ngrep() { return 2; }\n"
        for check in ('assert_nft_sets_empty', 'wait_for_nft_sets_empty'):
            with self.subTest(check=check):
                self.expect(False, self.run_case('s5.sh', body + f'{check} zhlab-x S5 peer4\n'))

    def test_s5_drop_counter_must_exist(self):
        rule = '  counter packets 0 bytes 0 drop'
        for text, ok in ((rule, True), ('  chain echo_out {', False)):
            with self.subTest(text=text):
                body = f"lab_ns_exec() {{ echo '{text}'; }}\nn=$(nft_echo_out_drops zhlab-x)\n[[ $n == 0 ]]\n"
                self.expect(ok, self.run_case('s5.sh', body))

    def test_s5_node_counts_compare_whole_fields(self):
        source = (HERE / 's5.sh').read_text(encoding='utf-8')
        block = source.split('> "$OUTPUT_DIR/s5-network-after.log"\n', 1)[1].split('\n\n', 1)[0]
        for line, ok in (('nodes_active=3 nodes_removed=1', True), ('nodes_active=30 nodes_removed=1', False),
                         ('nodes_active=3 nodes_removed=10', False)):
            with self.subTest(line=line):
                body = f"net_info_after='{line}'\nfake() {{\n{block}\n}}\nfake\n"
                self.expect(ok, self.run_case('s5.sh', body, [('s5-network-after.log', line + '\n')]))

    worker = '''
MEMBER_A_NS=zhlab-a BIN_DIR=. SOCK_A=s NODE_B_ID=b
drop_owned_pid() { :; }
lab_ns_exec() { echo '{"transmitted":1,"received":1,"rttAvgMs":1}'; }
s6_ping_worker stop phase "$LOG" &
worker_pid=$!
unset -f sleep
for ((i=0; i<100; i++)); do [[ ! -s $LOG ]] || break; kill -0 $worker_pid 2>/dev/null || break; sleep 0.02; done
'''

    def test_s6_worker_failures_reach_the_scenario(self):
        for name, log, files, ok in (
                ('healthy', 'ping.log', [('phase', 'controller_down\n')], True),
                ('unwritable log', 'missing/ping.log', [('phase', 'controller_down\n')], False),
                ('missing phase', 'ping.log', [], False), ('empty phase', 'ping.log', [('phase', '')], False)):
            with self.subTest(name=name):
                body = f'LOG={log}\n' + self.worker + 's6_stop_ping_worker worker_pid stop\n! grep -q phase=unknown "$LOG"\n'
                self.expect(ok, self.run_case('s6.sh', body, files))

    def test_s6_early_term_is_a_failure(self):
        body = 'LOG=ping.log\n' + self.worker + 'kill -TERM $worker_pid\ns6_stop_ping_worker worker_pid stop\n'
        self.expect(False, self.run_case('s6.sh', body, [('phase', 'post_restart\n')]))

    def test_s6_stuck_worker_does_not_block(self):
        body = ('drop_owned_pid() { :; }\nkill() { :; }\nwait() { command sleep 60; }\nworker_pid=42\n'
                's6_stop_ping_worker worker_pid stop\n')
        self.expect(False, self.run_case('s6.sh', body))

    def test_s6_reconnect_loss_counts_each_agent(self):
        ok, at_a, at_b, odd = ('0 1 1', '1 0 0', '1 1 0', '1 1 1')
        for name, probes, applies, passes in (
                ('none', [ok, ok], '1 1', True), ('one at A', [at_a, ok], '1 0', True),
                ('one at B', [ok, at_b], '0 1', True), ('one at each', [at_a, at_b, ok], '1 1', True),
                ('two at A, one install', [at_a, ok, at_a], '1 2', False),
                ('two at B, one install', [at_b, ok, at_b], '2 1', False),
                ('two at B, two installs', [at_b, at_b, ok], '1 2', True),
                ('three at B, three installs', [at_b, at_b, at_b], '1 3', False),
                ('one at A, no install', [at_a, ok], '0 1', False), ('unexplained', [odd, ok], '2 2', False)):
            lines = ['seq=0 phase=pre_restart rc=1 transmitted=0 received=0 rtt_avg_ms=0']
            for probe in probes:
                rc, tx, rx = probe.split()
                lines.append(f'seq=1 phase=reconnecting rc={rc} transmitted={tx} received={rx} rtt_avg_ms=0')
            with self.subTest(name=name):
                self.expect(passes, self.run_case('s6.sh', f's6_assert_reconnect_loss log sum {applies}\ngrep -q lost_a= sum\n',
                                                  [('log', '\n'.join(lines) + '\n')]))

    def test_s6_counts_installs_after_the_restart_only(self):
        apply = 'event=apply outcome=success\n'
        self.expect(True, self.run_case('s6.sh', '[[ $(s6_count_applies_after log 2) == 1 ]]\n',
                                        [('log', apply + 'x\n' + 'event=apply outcome=failure\n' + apply)]))

    def test_s6_settle_waits_for_the_last_apply(self):
        apply = 'event=apply outcome=success'
        body = ('n=0\nsleep() { n=$((n + 1)); if ((n %s)); then echo "' + apply + '" >> b; fi; }\n'
                's6_wait_for_applies_to_settle x a b\n(( n %s ))\n')
        files = [('a', apply + '\n'), ('b', '')]
        self.expect(True, self.run_case('s6.sh', body % ('== 10', '>= 24'), files))
        self.expect(False, self.run_case('s6.sh', body % ('% 5 == 0', '> 0'), files))
        self.expect(False, self.run_case('s6.sh', 's6_wait_for_applies_to_settle x missing\n'))

    def test_s6_log_slice_rejects_scan_errors(self):
        log = 'state=backoff\nstate=authenticating\nstate=connected\nevent=apply outcome=success\n'
        call = 's6_assert_log_slice log 0 a\n'
        self.expect(True, self.run_case('s6.sh', call, [('log', log)]))
        self.expect(False, self.run_case('s6.sh', call, [('log', log + 'event=apply outcome=failure\n')]))
        for pattern in ('reason=', 'outcome=failure'):
            with self.subTest(pattern=pattern):
                stub = f'grep() {{ if [[ "$*" == *"{pattern}"* ]]; then return 2; fi; command grep "$@"; }}\n'
                self.expect(False, self.run_case('s6.sh', stub + call, [('log', log)]))

    def test_shared_helpers_separate_errors_from_absence(self):
        files = [('log', 'one\ntwo\n')]
        for body, ok in (('lab_grep_absent -F three log', True), ('lab_grep_absent -F two log', False),
                         ('lab_grep_absent -F two missing', False),
                         ('[[ $(lab_count_matches three log) == 0 ]]', True),
                         ('[[ $(lab_count_matches one log) == 1 ]]', True),
                         ('n=$(lab_count_matches one missing)', False)):
            with self.subTest(body=body):
                self.expect(ok, self.run_case('s6.sh', body + '\n', files))

    def test_no_inverted_grep_assertions(self):
        for path in HERE.parent.rglob('*.sh'):
            with self.subTest(path=path.name):
                self.assertNotRegex(path.read_text(encoding='utf-8'), r'(?m)^\s*! grep ')


if __name__ == '__main__':
    unittest.main()
