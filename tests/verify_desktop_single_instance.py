"""Manual Windows regression: alias argv[0] versus notification-style activation.

Requires psutil. Runs minimized real packaged desktops with disposable app
data and CODEX_HOME. No --user-data-dir switch: native
profile discovery must run, otherwise this regression would be concealed.
This exercises the notification command line, not a real WpnService toast click.
"""
import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from controller.core import atomic_json
from desktop_processes import Windows, ExtendedLimits, same_path
from desktop_startup import JobAccounting, connected
import desktop_trial as launcher


def wait_for(predicate, timeout=120):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.2)
    raise AssertionError('Timed out waiting for desktop evidence')


def bind(dll, name, result, *args):
    function = getattr(dll, name)
    function.restype, function.argtypes = result, list(args)
    return function


def native_profiles(user, pids):
    """Chromium's message-only singleton windows on this thread's desktop."""
    rows = {}
    window = None
    while True:
        window = user.FindWindowExW(W.HWND(-3), window, 'Chrome_MessageWindow', None)
        if not window:
            return rows
        pid = W.DWORD()
        user.GetWindowThreadProcessId(window, C.byref(pid))
        title = C.create_unicode_buffer(32768)
        user.GetWindowTextW(window, title, len(title))
        if pid.value in pids and title.value:
            rows[pid.value] = title.value


def engines(pid):
    try:
        return sorted(p.pid for p in psutil.Process(pid).children(recursive=True)
                      if p.name().lower() == 'codex.exe')
    except psutil.NoSuchProcess:
        return []


def run_case(work, selected, legacy):
    api = Windows()
    user = C.WinDLL('user32', use_last_error=True)
    bind(user, 'FindWindowExW', W.HWND, W.HWND, W.HWND, W.LPCWSTR, W.LPCWSTR)
    bind(user, 'GetWindowThreadProcessId', W.DWORD, W.HWND, C.POINTER(W.DWORD))
    bind(user, 'GetWindowTextW', C.c_int, W.HWND, W.LPWSTR, C.c_int)
    bind(api.kernel, 'OpenThread', W.HANDLE, W.DWORD, W.BOOL, W.DWORD)
    bind(api.kernel, 'ResumeThread', W.DWORD, W.HANDLE)
    bind(api.kernel, 'GetPackageFamilyName', W.LONG, W.HANDLE, C.POINTER(W.UINT), W.LPWSTR)
    bind(api.kernel, 'QueryInformationJobObject', W.BOOL, W.HANDLE, C.c_int,
         C.c_void_p, W.DWORD, C.c_void_p)
    job = api.check(api.kernel.CreateJobObjectW(None, None))
    limits = ExtendedLimits()
    limits.basic.flags = 0x2000
    children = []
    outputs = []
    report = dict(legacy=legacy)
    try:
        api.check(api.kernel.SetInformationJobObject(job, 9, C.byref(limits), C.sizeof(limits)))
        home, roaming, electron = work/'home', work/'roaming', work/'electron'
        for path in (home, roaming, electron):
            path.mkdir(parents=True)
        (home/'config.toml').write_text('[features]\nplugins=false\n', encoding='utf-8')
        env = dict(os.environ, CODEX_HOME=str(home), APPDATA=str(roaming),
                   CODEX_ELECTRON_USER_DATA_PATH=str(electron), CODEX_ELECTRON_START_IN_BACKGROUND='1',
                   CODEX_DEV_BROWSER_SESSION_LOOKUP='0')
        for key in ('CODEX_SQLITE_HOME', 'CODEX_ACCESS_TOKEN', 'OPENAI_API_KEY', 'CODEX_API_KEY',
                    'CODEX_APP_RUNTIME_CLI_PATH', 'CODEX_WINDOWS_REGISTERED_CORE',
                    'CODEX_WINDOWS_SANDBOX_PACKAGE_FAMILY'):
            env.pop(key, None)
        alias = str(launcher.execution_alias(selected['desktop']))
        expected_family = launcher.official_app_id(selected['desktop']).split('!')[0]

        def launch(name, mode, arguments=()):
            output = (work/(name+'.log')).open('w', encoding='utf-8')
            outputs.append(output)
            info = subprocess.STARTUPINFO()
            info.dwFlags = subprocess.STARTF_USESHOWWINDOW
            info.wShowWindow = 7  # SW_SHOWMINNOACTIVE
            options = dict(startupinfo=info, creationflags=4 | subprocess.CREATE_NO_WINDOW,
                           stdin=subprocess.DEVNULL, stdout=output, stderr=output)
            choice = dict(selected, mode='official' if mode == 'official' else 'custom-trial')
            if mode == 'fixed':
                child = launcher.launch_custom(choice, env=env, arguments=arguments, **options)
            else:
                argv0 = alias if mode == 'legacy' else selected['desktop']
                child = subprocess.Popen([argv0, *arguments], executable=alias,
                    cwd=str(Path(selected['desktop']).parent),
                    env=launcher.launch_environment(env, choice), **options)
            children.append(child)
            try:
                api.check(api.kernel.AssignProcessToJobObject(job, int(child._handle)))
                family = C.create_unicode_buffer(1024)
                size = W.UINT(len(family))
                assert api.kernel.GetPackageFamilyName(int(child._handle), C.byref(size), family) == 0
                assert family.value == expected_family
                threads = psutil.Process(child.pid).threads()
                assert len(threads) == 1, threads
                thread = api.check(api.kernel.OpenThread(2, False, threads[0].id))
                try:
                    assert api.kernel.ResumeThread(thread) != 0xffffffff
                finally:
                    api.kernel.CloseHandle(thread)
            except BaseException:
                child.terminate()
                child.wait(timeout=5)
                raise
            return child

        first = launch('primary', 'legacy' if legacy else 'fixed')
        wait_for(lambda: connected((work/'primary.log').read_text(encoding='utf-8', errors='replace')))
        initial_engines = wait_for(lambda: engines(first.pid))
        assert len(initial_engines) == 1, initial_engines
        assert same_path(psutil.Process(initial_engines[0]).exe(), selected['engine'])
        profiles = native_profiles(user, {first.pid})
        assert first.pid in profiles, profiles
        Path(profiles[first.pid]).resolve().relative_to(roaming.resolve())
        expected_name = Path(alias).stem if legacy else 'Codex'
        assert Path(profiles[first.pid]).name == expected_name, profiles
        report.update(primary_pid=first.pid, engine_pid=initial_engines[0],
                      native_profile=Path(profiles[first.pid]).relative_to(work).as_posix(),
                      connected=True, package_identity=True)
        print(json.dumps(report), flush=True)
        attempts = []
        for name, mode, arguments in [('notification', 'official', ('type=click&tag=codex-retry-test',)),
                                     ('official-relaunch', 'official', ()),
                                     ('custom-relaunch', 'fixed', ())]:
            child = launch(name, mode, arguments)
            if legacy:
                wait_for(lambda: child.pid in native_profiles(user, {child.pid}))
                after = native_profiles(user, {first.pid, child.pid})
                assert child.poll() is None and len(after) == 2, after
                assert after[first.pid] != after[child.pid], after
                Path(after[child.pid]).resolve().relative_to(roaming.resolve())
                report.update(duplicate_reproduced=True, duplicate_pid=child.pid,
                    duplicate_profile=Path(after[child.pid]).relative_to(work).as_posix())
                break
            code = child.wait(timeout=20)
            assert code == 0, (name, code)
            assert first.poll() is None and engines(first.pid) == initial_engines
            assert native_profiles(user, {p.pid for p in children}) == profiles
            attempts.append(dict(name=name, activation_pid=child.pid, exit_code=code,
                                 primary_preserved=True, engine_preserved=True))
        report['activations'] = attempts
    finally:
        api.check(api.kernel.TerminateJobObject(job, 0))
        def empty():
            info = JobAccounting()
            api.check(api.kernel.QueryInformationJobObject(job, 1, C.byref(info), C.sizeof(info), None))
            return info.active == 0
        wait_for(empty, 10)
        for child in children:
            child.wait(timeout=5)
        for output in outputs:
            output.close()
        api.kernel.CloseHandle(job)
        report['cleaned'] = True
    return report


def main():
    resources = launcher.installed_resources()
    pointer = json.loads((ROOT/'state/desktop-trial.json').read_text(encoding='utf-8'))
    selected = dict(mode='custom-trial', desktop=str(resources.parent/'ChatGPT.exe'),
                    engine=str(Path(pointer['runtime'])/'codex.exe'))
    protected = {p.pid: p.create_time() for p in psutil.process_iter(['name'])
                 if p.info['name'].lower() in ('chatgpt.exe', 'codex.exe')}
    with tempfile.TemporaryDirectory(prefix='notification-', dir=ROOT/'logs') as temp:
        work = Path(temp)
        results = [run_case(work/name, selected, legacy) for name, legacy in [('legacy', True), ('fixed', False)]]
    assert all(psutil.Process(pid).create_time() == created for pid, created in protected.items())
    report = dict(passed=True, cases=results, existing_processes_preserved=True,
                  scope='Real default native-profile discovery and notification-style command-line activation; no WpnService toast click.')
    atomic_json(ROOT/'logs/desktop-single-instance-verification.json', report)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
