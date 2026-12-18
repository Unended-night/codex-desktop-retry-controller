"""Real desktop readiness requires connection, identity, ownership and cleanup."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import desktop_startup as startup


class DesktopStartupTests(unittest.TestCase):
    def test_publication_launch_keeps_official_argv0_and_isolated_profile(self):
        selected = dict(mode='custom-trial', desktop=r'C:\Program Files\Codex\ChatGPT.exe',
                        engine='copy.exe')
        profile = Path('isolated profile')
        api = Mock()
        api.kernel.ResumeThread.return_value = 1
        environment = {'CODEX_DEV_BROWSER_SESSION_LOOKUP': '1'}
        with tempfile.TemporaryFile() as output, \
                patch.object(startup.launcher, 'execution_alias', return_value=Path('registered-alias.exe')), \
                patch.object(startup.os, 'set_handle_inheritable'), \
                patch('_winapi.CreateProcess', return_value=(101, 102, 103, 104)) as create, \
                patch('_winapi.CloseHandle'):
            with startup.owned_desktop(api, 100, selected, environment, profile, output) as pid:
                self.assertEqual(pid, 103)
        args = create.call_args.args
        self.assertEqual(args[0], 'registered-alias.exe')
        self.assertEqual(args[1], startup.subprocess.list2cmdline(
            [selected['desktop'], '--user-data-dir='+str(profile)]))
        self.assertEqual(args[5], 4 | startup.subprocess.CREATE_NO_WINDOW)
        self.assertEqual(args[6], {'CODEX_CLI_PATH': 'copy.exe', 'CODEX_DEV_BROWSER_SESSION_LOOKUP': '0'})
        self.assertEqual(environment, {'CODEX_DEV_BROWSER_SESSION_LOOKUP': '1'})
        api.kernel.AssignProcessToJobObject.assert_called_once_with(100, 101)
        api.kernel.TerminateProcess.assert_called_once_with(101, 0)

    def test_bootstrap_spawn_and_remote_connection_are_not_readiness(self):
        self.assertFalse(startup.connected('stdio_transport_spawned pid=17'))
        self.assertFalse(startup.connected('remote_connections.connection_state_changed hostId=local state=connecting'))
        self.assertFalse(startup.connected('remote_connections.connection_state_changed hostId=remote state=connected'))
        self.assertFalse(startup.connected('remote_connections.connection_state_changed hostId=local state=connected-later'))
        self.assertTrue(startup.connected('remote_connections.connection_state_changed hostId=local state=connected progress=null'))

    def test_engine_observation_is_scoped_to_isolated_desktop_tree(self):
        desktop = r'C:\WindowsApps\OpenAI.Codex_1\app\ChatGPT.exe'
        rows = [dict(ProcessId=2, ParentProcessId=1, ExecutablePath=desktop),
                dict(ProcessId=3, ParentProcessId=2, ExecutablePath='copy.exe'),
                dict(ProcessId=9, ParentProcessId=8, ExecutablePath='copy.exe')]
        self.assertEqual([p['ProcessId'] for p in startup.engine_children(rows, 1, 'copy.exe')], [3])
        self.assertEqual(startup.engine_children(rows, 1, 'official.exe'), [])

    def test_receipt_requires_all_proofs_and_matching_image(self):
        valid = dict(connected=True, package_identity=True, job_owned=True, cleaned=True, engine_sha256='hash')
        self.assertTrue(startup.valid(valid, 'hash'))
        self.assertFalse(startup.valid(valid, 'different'))
        for field in valid:
            report = dict(valid)
            del report[field]
            self.assertFalse(startup.valid(report, 'hash'))


if __name__ == '__main__':
    unittest.main()
