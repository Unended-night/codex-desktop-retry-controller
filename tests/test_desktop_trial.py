"""Guard against stale runtime selection or global environment mutation."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from desktop_trial import digest, launch_environment, running_desktops, selection
import desktop_trial as launcher


class LauncherTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        self.resources=root/'app/resources';self.resources.mkdir(parents=True)
        self.runtime=root/'runtime';self.runtime.mkdir()
        self.config=root/'config.toml';self.config.write_text('sandbox_mode="workspace-write"',encoding='utf-8')
        (self.resources.parent/'ChatGPT.exe').write_bytes(b'desktop')
        (self.resources/'app.asar').write_bytes(b'desktop-source')
        names=['codex.exe','codex-code-mode-host.exe','codex-command-runner.exe','codex-windows-sandbox-setup.exe','rg.exe']
        for name in names:
            (self.resources/name).write_bytes(('official-'+name).encode())
            (self.runtime/name).write_bytes(('verified-'+name).encode())
        (self.runtime/'validation.json').write_text(json.dumps({'trial_eligible':True}),encoding='utf-8')
        self.manifest=dict(format=1,profile={'max_retries':25,'interval_ms':1000},activation='app-server-tested-desktop-trial',resources=str(self.resources),
            desktop_sha256=digest(self.resources.parent/'ChatGPT.exe'),app_asar_sha256=digest(self.resources/'app.asar'),
            recipe_sha256='recipe',config_path=str(self.config),config_sha256=digest(self.config),
            official_files={n:digest(self.resources/n) for n in names},runtime_files={n:digest(self.runtime/n) for n in names},
            validation_sha256=digest(self.runtime/'validation.json'))

    def select(self,**changes):
        return selection(self.resources,self.runtime,dict(self.manifest,**changes),self.config,'recipe')

    def test_verified_build_uses_copy(self):
        self.assertEqual(self.select()['mode'],'custom-trial')

    def test_updated_desktop_and_helper_fall_back(self):
        for path in [self.resources/'app.asar',self.resources/'codex.exe',self.resources/'codex-code-mode-host.exe']:
            original=path.read_bytes();path.write_bytes(b'updated')
            self.assertEqual(self.select()['mode'],'official')
            path.write_bytes(original)
        self.assertEqual(self.select(resources=str(self.resources/'new-package'))['mode'],'official')

    def test_damaged_copy_missing_helper_or_report_falls_back(self):
        for path in [self.runtime/'codex.exe',self.runtime/'codex-command-runner.exe',self.runtime/'validation.json']:
            original=path.read_bytes();path.unlink()
            self.assertEqual(self.select()['mode'],'official')
            path.write_bytes(original)

    def test_new_recipe_or_unapproved_runtime_falls_back(self):
        self.assertEqual(self.select(recipe_sha256='changed')['mode'],'official')
        self.assertEqual(self.select(activation='not-approved')['mode'],'official')

    def test_legacy_runtime_allows_changed_or_missing_configuration(self):
        self.config.write_text('sandbox_mode="danger-full-access"',encoding='utf-8')
        self.assertEqual(self.select()['mode'],'custom-trial')
        self.config.unlink()
        self.assertEqual(self.select()['mode'],'custom-trial')

    def test_environment_is_process_local_and_fallback_clears_override(self):
        original={'CODEX_CLI_PATH':'old.exe','CODEX_HOME':'existing-home','ELECTRON_RUN_AS_NODE':'1'}
        custom=launch_environment(original,{'mode':'custom-trial','engine':'copy.exe'})
        fallback=launch_environment(original,{'mode':'official','engine':'official.exe'})
        self.assertEqual(custom['CODEX_CLI_PATH'],'copy.exe')
        self.assertNotIn('CODEX_CLI_PATH',fallback)
        self.assertNotIn('ELECTRON_RUN_AS_NODE',custom)
        self.assertEqual(custom['CODEX_HOME'],'existing-home')
        self.assertEqual(original['CODEX_CLI_PATH'],'old.exe')

    def test_active_desktop_detection(self):
        processes=[{'ProcessId':7,'ExecutablePath':r'C:\Program Files\WindowsApps\OpenAI.Codex_1\app\ChatGPT.exe'},
                   {'ProcessId':8,'ExecutablePath':r'C:\Other\ChatGPT.exe'}]
        self.assertEqual([p['ProcessId'] for p in running_desktops(processes)],[7])

    def test_registered_entry_follows_manifest_instead_of_version_or_app_id(self):
        package = self.resources/'OpenAI.Codex_26.1212.4238.0_x64__2p2nqsd0c76g0'
        package.mkdir()
        manifest = package/'AppxManifest.xml'
        manifest.write_text('''<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
          <Identity Name="OpenAI.Codex" />
          <Applications>
            <Application Id="DesktopNext" Executable="app/ChatGPT.exe" />
            <Application Id="Helper" Executable="app/resources/helper.exe" />
          </Applications>
        </Package>''', encoding='utf-8')
        desktop = package/'app/ChatGPT.exe'
        self.assertEqual(launcher.official_app_id(desktop), 'OpenAI.Codex_2p2nqsd0c76g0!DesktopNext')
        text = manifest.read_text(encoding='utf-8')
        for changed in (text.replace('Name="OpenAI.Codex"', 'Name="Other"'),
                        text.replace('app/ChatGPT.exe', 'app/Missing.exe'),
                        text.replace('app/resources/helper.exe', 'app/ChatGPT.exe')):
            with self.subTest(manifest=changed):
                manifest.write_text(changed, encoding='utf-8')
                with self.assertRaises(launcher.ControllerError):
                    launcher.official_app_id(desktop)

    def test_forced_official_bypasses_custom_files_and_remains_read_only_on_check(self):
        with patch.object(launcher, 'installed_resources', return_value=self.resources), \
                patch.object(launcher, 'get_selection', side_effect=AssertionError('custom state read')), \
                patch.object(launcher, 'process_snapshot', return_value=[]), \
                patch.object(launcher, 'save_status') as save, \
                patch.object(launcher, 'activate_official') as activate, \
                patch('builtins.print'):
            self.assertEqual(launcher._main(['--official', '--check']), 0)
        activate.assert_not_called()
        self.assertEqual(save.call_args.args[1]['mode'], 'official')

    def test_execution_alias_follows_selected_application_and_requires_registered_link(self):
        import xml.etree.ElementTree as ET
        desktop = self.resources.parent/'ChatGPT.exe'
        local = Path(self.temp.name)/'local'
        document = '''<Application xmlns:uap="urn:test">
          <Extensions><uap:Extension Category="windows.appExecutionAlias" Executable="app/ChatGPT.exe">
            <uap:AppExecutionAlias><uap:ExecutionAlias Alias="renamed-desktop.exe" /></uap:AppExecutionAlias>
          </uap:Extension></Extensions></Application>'''
        with patch.object(launcher, 'registered_entry', return_value=('OpenAI.Codex_fixture!Next', ET.fromstring(document))), \
                patch.dict(launcher.os.environ, {'LOCALAPPDATA': str(local)}), \
                patch.object(Path, 'lstat', return_value=SimpleNamespace(st_reparse_tag=0x8000001b)):
            alias = launcher.execution_alias(desktop)
        self.assertEqual(alias, local/'Microsoft/WindowsApps/OpenAI.Codex_fixture/renamed-desktop.exe')
        for changed in (document.replace('windows.appExecutionAlias', 'unknown'),
                        document.replace('app/ChatGPT.exe', 'app/helper.exe'),
                        document.replace('renamed-desktop.exe', '../escape.exe'),
                        document.replace('<uap:ExecutionAlias Alias="renamed-desktop.exe" />',
                                         '<uap:ExecutionAlias Alias="one.exe" /><uap:ExecutionAlias Alias="two.exe" />')):
            with self.subTest(document=changed), \
                    patch.object(launcher, 'registered_entry', return_value=('OpenAI.Codex_fixture!Next', ET.fromstring(changed))):
                with self.assertRaises(launcher.ControllerError):
                    launcher.execution_alias(desktop)
        with patch.object(launcher, 'registered_entry', return_value=('OpenAI.Codex_fixture!Next', ET.fromstring(document))), \
                patch.object(Path, 'lstat', return_value=SimpleNamespace(st_reparse_tag=0)):
            with self.assertRaises(launcher.ControllerError):
                launcher.execution_alias(desktop)

    def test_fallback_uses_registered_activation_and_keeps_official_taskbar(self):
        selected = dict(mode='official', engine='official.exe', desktop='ChatGPT.exe', reason='failed validation')
        with patch.object(launcher, 'get_selection', return_value=selected), \
                patch.object(launcher, 'process_snapshot', return_value=[]), \
                patch.object(launcher, 'save_status') as save, \
                patch.object(launcher, 'activate_official', return_value=123) as activate, \
                patch.object(launcher.subprocess, 'Popen') as spawn, \
                patch.object(launcher, 'taskbar') as taskbar, \
                patch.object(launcher.time, 'monotonic', side_effect=[0, 26]):
            notices = []
            self.assertEqual(launcher._main([], notifications=notices), 0)
        activate.assert_called_once_with('ChatGPT.exe')
        spawn.assert_not_called()
        taskbar.assert_not_called()
        launch = next(call.args[1] for call in save.call_args_list if call.args[0] == 'desktop-last-launch.json')
        self.assertEqual(launch['launcher_child_pid'], 123)
        self.assertEqual(launch['launch_method'], 'registered-app')
        self.assertEqual([title for title, _ in notices], ['使用官方引擎', '官方启动需要检查'])

    def test_failed_registered_activation_never_retries_direct_executable(self):
        selected = dict(mode='official', engine='official.exe', desktop='ChatGPT.exe', reason='incompatible')
        with patch.object(launcher, 'get_selection', return_value=selected), \
                patch.object(launcher, 'process_snapshot', return_value=[]), \
                patch.object(launcher, 'save_status'), \
                patch.object(launcher, 'activate_official', side_effect=OSError('activation failed')), \
                patch.object(launcher.subprocess, 'Popen') as spawn:
            with self.assertRaisesRegex(OSError, 'activation failed'):
                launcher._main([], notifications=[])
        spawn.assert_not_called()

    def test_custom_launch_keeps_official_argv0_with_registered_alias(self):
        selected = dict(mode='custom-trial', desktop=str(self.resources.parent/'ChatGPT.exe'), engine='copy.exe')
        base = {'CODEX_CLI_PATH': 'old', 'ELECTRON_RUN_AS_NODE': '1'}
        with patch.object(launcher, 'execution_alias', return_value=Path('registered-alias.exe')), \
                patch.object(launcher.subprocess, 'Popen') as spawn:
            launcher.launch_custom(selected, env=base, arguments=('codex://threads/example',))
        self.assertEqual(spawn.call_args.args[0], [selected['desktop'], 'codex://threads/example'])
        self.assertEqual(spawn.call_args.kwargs['executable'], 'registered-alias.exe')
        self.assertEqual(spawn.call_args.kwargs['env'], {'CODEX_CLI_PATH': 'copy.exe'})
        self.assertEqual(base['CODEX_CLI_PATH'], 'old')

    def test_normal_custom_launch_does_not_repeat_publication_startup_check(self):
        selected = dict(mode='custom-trial', desktop='ChatGPT.exe', engine='copy.exe', reason='native passed')
        with patch.object(launcher, 'get_selection', return_value=selected), \
                patch.object(launcher, 'process_snapshot', return_value=[]), \
                patch.object(launcher, 'save_status'), \
                patch('desktop_startup.check', side_effect=AssertionError('Repeated desktop validation')) as check, \
                patch.object(launcher, 'launch_custom') as custom, \
                patch.object(launcher, 'activate_official', return_value=123) as official, \
                patch.object(launcher, 'taskbar'), \
                patch.object(launcher.time, 'monotonic', side_effect=[0, 26]):
            notices = []
            self.assertEqual(launcher._main([], notifications=notices), 0)
        custom.assert_called_once_with(selected)
        official.assert_not_called()
        check.assert_not_called()


class RegisteredEntryTest(unittest.TestCase):
    desktop = (launcher.ROOT/'tests/fixtures'/
               'OpenAI.Codex_99.2.3.4_x64__2p2nqsd0c76g0/app/ChatGPT.exe')
    main = '<Application Id="DesktopNext" Executable="app/ChatGPT.exe" />'
    secondary = ('<Application Id="ToolNext" Executable="app/ChatGPT.exe" '
                 'mode:Parameters="--open-tool" />')

    def resolve(self, applications):
        document = ('<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" '
                    'xmlns:mode="http://schemas.microsoft.com/appx/manifest/uap/windows10/10">'
                    '<Identity Name="OpenAI.Codex" /><Applications>'+applications+
                    '</Applications></Package>')
        with patch.object(launcher.ET, 'parse', return_value=ET.ElementTree(ET.fromstring(document))):
            return launcher.registered_entry(self.desktop)

    def test_shared_executable_selects_default_regardless_of_order_or_app_id(self):
        for applications in (self.main+self.secondary, self.secondary+self.main):
            with self.subTest(applications=applications):
                app_id, entry = self.resolve(applications)
                self.assertEqual(app_id, 'OpenAI.Codex_2p2nqsd0c76g0!DesktopNext')
                self.assertEqual(entry.get('Id'), 'DesktopNext')

    def test_empty_startup_parameters_still_select_default(self):
        for value in ('', '   '):
            with self.subTest(value=value):
                main = self.main.replace(' />', ' mode:Parameters="'+value+'" />')
                self.assertTrue(self.resolve(self.secondary+main)[0].endswith('!DesktopNext'))

    def test_two_default_entries_remain_ambiguous(self):
        for extra in ('', self.secondary):
            with self.subTest(extra=extra), self.assertRaises(launcher.ControllerError):
                self.resolve(self.main+self.main.replace('DesktopNext', 'AnotherDesktop')+extra)

    def test_parameterized_only_entries_are_rejected(self):
        for applications in (self.secondary, self.secondary+self.secondary.replace('ToolNext', 'OtherTool')):
            with self.subTest(applications=applications), self.assertRaises(launcher.ControllerError):
                self.resolve(applications)

    def test_alias_belongs_to_selected_default_entry(self):
        alias = ('<Extensions><mode:Extension Category="windows.appExecutionAlias">'
                 '<mode:AppExecutionAlias><mode:ExecutionAlias Alias="desktop-next.exe" />'
                 '</mode:AppExecutionAlias></mode:Extension></Extensions>')
        main = self.main.replace(' />', '>'+alias+'</Application>')
        secondary = self.secondary.replace(' />', '>'+alias.replace('desktop-next.exe', 'tool-next.exe')+'</Application>')
        selected = self.resolve(secondary+main)
        with patch.object(launcher, 'registered_entry', return_value=selected), \
                patch.object(Path, 'lstat', return_value=SimpleNamespace(st_reparse_tag=0x8000001b)):
            self.assertEqual(launcher.execution_alias(self.desktop).name, 'desktop-next.exe')


if __name__=='__main__':unittest.main()
