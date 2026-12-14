"""PG-39 observer failure/cleanup tests; no Bash, namespaces or host mutations."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    'abandon_pending', Path(__file__).with_name('abandon-pending.py'))
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)


class AbandonObserverTests(unittest.TestCase):
    def worker(self, polls):
        worker = Mock()
        worker.__enter__ = Mock(return_value=worker)
        worker.__exit__ = Mock(return_value=False)
        worker.poll.side_effect = polls
        worker.returncode = 5
        return worker

    def test_seen_and_missed_transient_are_distinct(self):
        for state in ('abandoning', 'down'):
            with self.subTest(state=state):
                worker = self.worker([None, 5, 5])
                output = io.StringIO()
                with patch.object(observer.subprocess, 'Popen', return_value=worker), \
                     patch.object(observer, 'status', side_effect=[state, 'down']), \
                     contextlib.redirect_stdout(output):
                    observer.observe('binary', 'socket', 'network', 'key')
                self.assertEqual(json.loads(output.getvalue()), {
                    'abandoning_observed': state == 'abandoning',
                    'cleared': True, 'enrollment_refused': True})
                worker.kill.assert_not_called()
                worker.wait.assert_called_once_with(timeout=3)

    def test_deadline_kills_and_joins_child_without_success_evidence(self):
        worker = self.worker([None, None])
        output = io.StringIO()
        with patch.object(observer.subprocess, 'Popen', return_value=worker), \
             patch.object(observer.time, 'monotonic', side_effect=[0, 21]), \
             contextlib.redirect_stdout(output), self.assertRaises(ValueError):
            observer.observe('binary', 'socket', 'network', 'key')
        worker.kill.assert_called_once_with()
        worker.wait.assert_called_once_with(timeout=3)
        self.assertEqual(output.getvalue(), '')

    def test_refusal_during_late_status_cannot_pass(self):
        worker = self.worker([None, 5, 5])
        output = io.StringIO()
        with patch.object(observer.subprocess, 'Popen', return_value=worker), \
             patch.object(observer.time, 'monotonic', side_effect=[0, 19, 21]), \
             patch.object(observer, 'status', side_effect=['abandoning', 'down']), \
             contextlib.redirect_stdout(output), self.assertRaises(ValueError):
            observer.observe('binary', 'socket', 'network', 'key')
        self.assertEqual(output.getvalue(), '')
        worker.wait.assert_called_once_with(timeout=3)

    def test_join_timeout_does_not_enter_unbounded_context_exit(self):
        worker = self.worker([None, None])
        worker.wait.side_effect = observer.subprocess.TimeoutExpired('up', 3)
        with patch.object(observer.subprocess, 'Popen', return_value=worker), \
             patch.object(observer, 'status', side_effect=ValueError), \
             self.assertRaises(observer.subprocess.TimeoutExpired):
            observer.observe('binary', 'socket', 'network', 'key')
        worker.kill.assert_called_once_with()
        worker.wait.assert_called_once_with(timeout=3)
        worker.__exit__.assert_not_called()

    def test_unexpected_success_is_refused(self):
        worker = self.worker([0, 0])
        worker.returncode = 0
        output = io.StringIO()
        with patch.object(observer.subprocess, 'Popen', return_value=worker), \
             contextlib.redirect_stdout(output), self.assertRaises(ValueError):
            observer.observe('binary', 'socket', 'network', 'key')
        worker.wait.assert_called_once_with(timeout=3)
        self.assertEqual(output.getvalue(), '')

    def test_status_rejects_authority_or_missing_abandonment_field(self):
        for fields in ({'gateOpen': True}, {'controllerConnected': True},
                       {'abandoning': False}, {'state': 'connected'},
                       {'state': 'down'}, {'state': 'connecting'}):
            value = {'state': 'abandoning', 'abandoning': True,
                     'gateOpen': False, 'controllerConnected': False}
            value.update(fields)
            result = Mock(returncode=0, stdout=json.dumps(value).encode())
            with patch.object(observer.subprocess, 'run', return_value=result), \
                 self.assertRaises(ValueError):
                observer.status('binary', 'socket')


if __name__ == '__main__':
    unittest.main()
