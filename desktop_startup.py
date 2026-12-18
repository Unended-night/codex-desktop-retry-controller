"""Initialize and test the actual desktop once before publishing a new copy.

The probe and all its children belong to a kill-on-close job. The real desktop
is never a member. A failed or cancelled probe cannot retain its single instance.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from controller.core import ControllerError, atomic_json
from desktop_processes import Windows, Process, ExtendedLimits, run_worker, same_path, wait_worker_gate
import desktop_trial as launcher

TIMEOUT = 600


class JobAccounting(C.Structure):
    _fields_ = [('times', C.c_longlong * 4), ('faults', W.DWORD), ('total', W.DWORD),
                ('active', W.DWORD), ('terminated', W.DWORD)]


@contextmanager
def owned_desktop(api, job, selected, env, profile, output):
    """Aliases can break inherited jobs. Assign the suspended process explicitly."""
    import _winapi
    import msvcrt
    # Empty test homes reach sign-in; keep its browser account probe disabled.
    env = dict(env, CODEX_DEV_BROWSER_SESSION_LOOKUP='0')
    alias = launcher.execution_alias(selected['desktop'])
    command = subprocess.list2cmdline([selected['desktop'], '--user-data-dir='+str(profile)])
    info = subprocess.STARTUPINFO()
    info.dwFlags = subprocess.STARTF_USESTDHANDLES | subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 7  # SW_SHOWMINNOACTIVE for the disposable test window.
    handle = msvcrt.get_osfhandle(output.fileno())
    process_handle = thread_handle = None
    with open(os.devnull, 'rb') as null:
        input_handle = msvcrt.get_osfhandle(null.fileno())
        info.hStdInput, info.hStdOutput, info.hStdError = input_handle, handle, handle
        info.lpAttributeList = {'handle_list': [input_handle, handle]}
        try:
            os.set_handle_inheritable(input_handle, True)
            os.set_handle_inheritable(handle, True)
            process_handle, thread_handle, pid, _ = _winapi.CreateProcess(
                str(alias), command, None, None, True, 4 | subprocess.CREATE_NO_WINDOW,
                launcher.launch_environment(env, selected), str(Path(selected['desktop']).parent), info)
        finally:
            os.set_handle_inheritable(input_handle, False)
            os.set_handle_inheritable(handle, False)
        try:
            api.check(api.kernel.AssignProcessToJobObject(job, int(process_handle)))
            api.kernel.ResumeThread.argtypes = [W.HANDLE]
            api.kernel.ResumeThread.restype = W.DWORD
            if api.kernel.ResumeThread(int(thread_handle)) == 0xffffffff:
                raise C.WinError(C.get_last_error())
            yield pid
        finally:
            # This exact handle belongs to the new isolated process even if
            # assignment failed. No user process is selected by a name or PID.
            if process_handle is not None:
                api.kernel.TerminateProcess(int(process_handle), 0)
                api.kernel.WaitForSingleObject(int(process_handle), 5000)
                _winapi.CloseHandle(process_handle)
            if thread_handle is not None:
                _winapi.CloseHandle(thread_handle)


def connected(text):
    # This is the renderer's completed local connection, not the short-lived
    # bootstrap probe or merely the creation of an app-server process.
    return any('remote_connections.connection_state_changed ' in line
               and re.search(r'(?:^|\s)hostId=local(?:\s|$)', line)
               and re.search(r'(?:^|\s)state=connected(?:\s|$)', line) for line in text.splitlines())


def engine_children(rows, root_pid, engine):
    desktop_ids = {root_pid}
    changed = True
    while changed:
        previous = len(desktop_ids)
        desktop_ids.update(row['ProcessId'] for row in launcher.running_desktops(rows)
                           if row['ParentProcessId'] in desktop_ids)
        changed = len(desktop_ids) != previous
    return [row for row in rows if row['ParentProcessId'] in desktop_ids
            and row.get('ExecutablePath') and same_path(row['ExecutablePath'], engine)]


def valid(report, engine):
    return (isinstance(report, dict) and report.get('connected') is True
            and report.get('package_identity') is True and report.get('job_owned') is True
            and report.get('engine_sha256') == engine and report.get('cleaned') is True)


def check(selected, directory, *, timeout=TIMEOUT):
    if not 0 < timeout <= TIMEOUT:
        raise ValueError('Invalid desktop startup timeout')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='startup-', dir=directory))
    interpreter = Path(sys.executable).with_name('python.exe')
    command = [str(interpreter), '-B', '-X', 'utf8', str(Path(__file__).resolve()),
               '--desktop', selected['desktop'], '--engine', selected['engine'], '--work', str(work),
               '--timeout', str(timeout)]
    with (work/'worker.log').open('w', encoding='utf-8') as log:
        code = run_worker(command, launcher.ROOT, log, timeout=timeout+45)
    try:
        report = json.loads((work/'result.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise ControllerError(f'隔离桌面检查未完成，未打开正式自定义窗口。日志：{work}') from None
    if code or report.get('error'):
        raise ControllerError(f'隔离桌面检查失败：{report.get("error", "测试进程异常")}。日志：{work}')
    if not valid(report, launcher.digest(Path(selected['engine']))):
        raise ControllerError(f'隔离桌面未确认连接到指定副本。日志：{work}')
    atomic_json(work/'result.json', report)
    # Only discard the successful disposable profiles, keeping connection proof.
    for name in ('home', 'profile'):
        try:
            target = work/name
            target.resolve().relative_to(work.resolve())
            shutil.rmtree(target)
        except OSError:
            pass  # A scanner may retain a file briefly; diagnostics stay scoped.
    return report


def probe(desktop, engine, work, timeout):
    home, profile = work/'home', work/'profile'
    home.mkdir(); profile.mkdir()
    (home/'config.toml').write_text('[features]\nplugins=false\n', encoding='utf-8')
    selected = dict(mode='custom-trial', desktop=str(desktop), engine=str(engine))
    env = dict(os.environ, CODEX_HOME=str(home), CODEX_ELECTRON_USER_DATA_PATH=str(profile),
               CODEX_ELECTRON_START_IN_BACKGROUND='1')
    for key in ('CODEX_SQLITE_HOME', 'CODEX_ACCESS_TOKEN', 'OPENAI_API_KEY', 'CODEX_API_KEY',
                'CODEX_APP_RUNTIME_CLI_PATH', 'CODEX_WINDOWS_REGISTERED_CORE', 'CODEX_WINDOWS_SANDBOX_PACKAGE_FAMILY'):
        env.pop(key, None)
    api = Windows()
    # MSIX activation has its own job hierarchy. Use a fresh empty nested job,
    # not the Python worker's existing job (the latter is rejected by Windows).
    job = api.check(api.kernel.CreateJobObjectW(None, None))
    limits = ExtendedLimits()
    limits.basic.flags = 0x2000
    api.check(api.kernel.SetInformationJobObject(job, 9, C.byref(limits), C.sizeof(limits)))
    started = time.monotonic()
    try:
        with (work/'desktop.log').open('w', encoding='utf-8') as output, \
                owned_desktop(api, job, selected, env, profile, output) as pid:
            with Process(api, pid, terminate=True) as process:
                print(f'Isolated desktop PID={pid}; profile={profile}', flush=True)
                member = W.BOOL()
                api.check(api.kernel.IsProcessInJob(process.handle, job, C.byref(member)))
                if not same_path(process.exe, desktop) or not member.value:
                    process.stop()
                    raise ControllerError('隔离桌面没有加入本次验证作业。')
                api.kernel.GetPackageFamilyName.argtypes = [W.HANDLE, C.POINTER(W.UINT), W.LPWSTR]
                api.kernel.GetPackageFamilyName.restype = W.LONG
                size = W.UINT(1024)
                family = C.create_unicode_buffer(size.value)
                result = api.kernel.GetPackageFamilyName(process.handle, C.byref(size), family)
                if result or family.value != launcher.official_app_id(desktop).split('!')[0]:
                    raise ControllerError('隔离桌面缺少所选官方包身份。')
                while time.monotonic()-started < timeout:
                    if not process.alive():
                        raise ControllerError('隔离桌面在连接前退出。')
                    text = (work/'desktop.log').read_text(encoding='utf-8', errors='replace')
                    if connected(text):
                        rows = engine_children(launcher.process_snapshot(), pid, engine)
                        if rows:
                            # Keep a handle so a recycled PID cannot satisfy the second observation.
                            with Process(api, rows[0]['ProcessId']) as server:
                                time.sleep(2)
                                api.check(api.kernel.IsProcessInJob(server.handle, job, C.byref(member)))
                                if server.alive() and same_path(server.exe, engine) and member.value:
                                    return dict(connected=True, package_identity=True, job_owned=True,
                                                engine_sha256=launcher.digest(engine),
                                                elapsed_seconds=round(time.monotonic()-started, 3),
                                                desktop_pid=pid, engine_pid=server.pid)
                    time.sleep(.5)
        raise ControllerError(f'隔离桌面准备超过 {timeout:g} 秒；未打开正式自定义窗口。')
    finally:
        try:
            api.check(api.kernel.TerminateJobObject(job, 0))
            api.kernel.QueryInformationJobObject.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.c_void_p]
            api.kernel.QueryInformationJobObject.restype = W.BOOL
            deadline = time.monotonic()+5
            while True:
                accounting = JobAccounting()
                api.check(api.kernel.QueryInformationJobObject(job, 1, C.byref(accounting), C.sizeof(accounting), None))
                if accounting.active == 0:
                    break
                if time.monotonic() >= deadline:
                    raise ControllerError('隔离桌面作业尚未完全退出，拒绝继续启动。')
                time.sleep(.05)
        finally:
            api.kernel.CloseHandle(job)


def main():
    parser = argparse.ArgumentParser()
    for name in ('desktop', 'engine', 'work', 'job-gate'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--timeout', type=float, required=True)
    args = parser.parse_args()
    wait_worker_gate(args.job_gate)
    work = Path(args.work)
    try:
        result = probe(Path(args.desktop), Path(args.engine), work, args.timeout)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        atomic_json(work/'result.json', dict(error=str(exc)))
        return 1
    atomic_json(work/'result.json', dict(result, cleaned=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
