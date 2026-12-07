"""P1-13 offline retry/count regressions; no namespaces or network access."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import unittest


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and shutil.which('awk'),
                     'requires Linux Bash and awk')
class OverlayEvidenceTests(unittest.TestCase):
    def test_s5_final_failed_retry_does_not_sleep(self):
        source = Path(__file__).with_name('s5.sh').read_text(encoding='utf-8')
        loop = source.split('  for reenable_try in ', 1)[1].split('\n  done', 1)[0]
        command = ('set -eu\nreenable_ok=0\nSOCK_B=unused\n'
                   'REACHABLE_B_NS=zhlab-test\nBIN_DIR=/unused\nOUTPUT_DIR=/dev\n'
                   'lab_ns_exec() { return 1; }\n'
                   'sleep() { printf "wait\\n"; }\n'
                   'for reenable_try in ' + loop.replace('"$OUTPUT_DIR/s5-reenable-up-b.json"', '/dev/null') +
                   '\ndone\n')
        proc = subprocess.run(['bash', '-c', command], capture_output=True, timeout=10, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [b'wait'] * 7)

    def test_s6_success_requires_one_transmitted_probe(self):
        source = Path(__file__).with_name('s6.sh').read_text(encoding='utf-8')
        programs = re.findall(r"awk '([^']*received=1[^']*)'", source)
        self.assertEqual(len(programs), 5)
        records = ''.join(
            f'seq=1 phase={phase} rc=0 transmitted={count} received=1 rtt_avg_ms=1\n'
            for phase in ('pre_restart', 'controller_down', 'reconnecting', 'post_restart')
            for count in (1, 0, 2))
        for program in programs:
            with self.subTest(program=program):
                proc = subprocess.run(['awk', program], input=records.encode(),
                                      capture_output=True, timeout=10, check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                expected = b'2' if 'max+0' in program else b'1'
                self.assertEqual(proc.stdout.strip(), expected)


if __name__ == '__main__':
    unittest.main()
