"""Collect buffered native evidence before terminating an owned test server."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from research import appserver_probe, probe_retries


class ShutdownTests(unittest.TestCase):
    def test_completed_turn_drains_stderr_at_eof(self):
        script = '''
import json, sys
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    if method == 'initialize':
        result = {'id': 1, 'result': {}}
    elif method == 'thread/start':
        result = {'id': 2, 'result': {'thread': {'id': 'fixture'}}}
    elif method == 'turn/start':
        result = {'method': 'turn/completed', 'params': {'turn': {'status': 'completed'}}}
    else:
        continue
    print(json.dumps(result), flush=True)
# Model a tracing writer that flushes buffered events during orderly shutdown.
print(json.dumps({'fields': {'message': 'retrying response stream', 'delay': '1.07s'}}), file=sys.stderr, flush=True)
'''
        original = subprocess.Popen
        processes = []
        def spawn(args, **kwargs):
            proc = original([sys.executable, '-B', '-u', '-c', script], **kwargs)
            processes.append(proc)
            return proc
        with tempfile.TemporaryDirectory(prefix='retry-server-shutdown-') as folder, \
                patch.object(appserver_probe.subprocess, 'Popen', side_effect=spawn):
            stdout, stderr, code, timed_out = appserver_probe.run('fixture.exe', folder, None, 10)
        self.assertEqual(code, 0)
        self.assertFalse(timed_out)
        self.assertEqual(processes[0].returncode, 0)
        self.assertEqual(probe_retries.retry_delays(stderr), [1070])
        self.assertIn('turn/completed', stdout)


if __name__ == '__main__':
    unittest.main()
