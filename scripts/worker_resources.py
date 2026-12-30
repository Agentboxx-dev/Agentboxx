"""Current worker measurements for the session soak. No external monitor required."""
import os
import sys
from pathlib import Path


def _linux():
    fields = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in ("VmRSS", "VmHWM"):
            fields[name] = int(value.split()[0]) * 1024
    # Children belong to the thread that launched them. Include pool workers.
    children = set()
    for task in Path("/proc/self/task").iterdir():
        try:
            children.update((task / "children").read_text().split())
        except FileNotFoundError:
            if task.exists():
                raise
    # listdir opens a descriptor on the directory itself.
    return dict(rss_bytes=fields["VmRSS"], peak_rss_bytes=fields["VmHWM"],
                descriptors=len(os.listdir("/proc/self/fd")) - 1, children=len(children))


if sys.platform == "win32":
    import ctypes as ct
    from ctypes.wintypes import BOOL, DWORD, FILETIME, HANDLE, LONG, MAX_PATH, WCHAR

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    SYNCHRONIZE = 0x100000
    ERROR_INVALID_PARAMETER = 87
    WAIT_OBJECT_0 = 0
    WAIT_TIMEOUT = 258

    class MemoryCounters(ct.Structure):
        _fields_ = [
            ("size", DWORD), ("faults", DWORD), ("peak", ct.c_size_t),
            ("working_set", ct.c_size_t), ("quotas_and_pagefile", ct.c_size_t * 6),
        ]

    class ProcessEntry(ct.Structure):
        _fields_ = [
            ("size", DWORD), ("usage", DWORD), ("pid", DWORD), ("heap", ct.c_size_t),
            ("module", DWORD), ("threads", DWORD), ("parent", DWORD),
            ("priority", LONG), ("flags", DWORD), ("name", WCHAR * MAX_PATH),
        ]

    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = HANDLE
    kernel.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
    kernel.OpenProcess.restype = HANDLE
    kernel.GetProcessTimes.argtypes = [HANDLE] + [ct.POINTER(FILETIME)] * 4
    kernel.WaitForSingleObject.argtypes = [HANDLE, DWORD]
    kernel.WaitForSingleObject.restype = DWORD
    kernel.GetProcessHandleCount.argtypes = [HANDLE, ct.POINTER(DWORD)]
    kernel.K32GetProcessMemoryInfo.argtypes = [HANDLE, ct.POINTER(MemoryCounters), DWORD]
    kernel.CreateToolhelp32Snapshot.restype = HANDLE
    kernel.CreateToolhelp32Snapshot.argtypes = [DWORD, DWORD]
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [HANDLE, ct.POINTER(ProcessEntry)]
    kernel.CloseHandle.argtypes = [HANDLE]

    def _created(handle):
        created, exited, system, user = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not kernel.GetProcessTimes(handle, ct.byref(created), ct.byref(exited),
                                      ct.byref(system), ct.byref(user)):
            raise ct.WinError(ct.get_last_error())
        return (created.dwHighDateTime << 32) | created.dwLowDateTime

    def _live_child(pid, worker_created):
        handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)
        if not handle:
            error = ct.get_last_error()
            if error == ERROR_INVALID_PARAMETER and pid:
                return False  # PID disappeared since the snapshot.
            raise ct.WinError(error)
        try:
            # A process older than this worker belongs to a previous owner
            # of its PID. Equal timestamps are possible for a real child.
            if _created(handle) < worker_created:
                return False
            state = kernel.WaitForSingleObject(handle, 0)
            if state == WAIT_OBJECT_0:
                return False
            if state != WAIT_TIMEOUT:
                raise ct.WinError(ct.get_last_error())
            return True
        finally:
            kernel.CloseHandle(handle)

    def _windows():
        worker = kernel.GetCurrentProcess()
        worker_created = _created(worker)
        memory = MemoryCounters(size=ct.sizeof(MemoryCounters))
        handles = DWORD()
        if not kernel.K32GetProcessMemoryInfo(worker, ct.byref(memory), memory.size):
            raise ct.WinError(ct.get_last_error())
        if not kernel.GetProcessHandleCount(worker, ct.byref(handles)):
            raise ct.WinError(ct.get_last_error())
        snapshot = kernel.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
        if snapshot == HANDLE(-1).value:
            raise ct.WinError(ct.get_last_error())
        children = 0
        try:
            entry = ProcessEntry(size=ct.sizeof(ProcessEntry))
            if not kernel.Process32FirstW(snapshot, ct.byref(entry)):
                raise ct.WinError(ct.get_last_error())
            while True:
                if entry.parent == os.getpid() and _live_child(entry.pid, worker_created):
                    children += 1
                if not kernel.Process32NextW(snapshot, ct.byref(entry)):
                    if ct.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                        raise ct.WinError(ct.get_last_error())
                    break
        finally:
            kernel.CloseHandle(snapshot)
        return dict(rss_bytes=memory.working_set, peak_rss_bytes=memory.peak,
                    descriptors=handles.value, children=children)


def measure():
    if sys.platform == "win32":
        return _windows()
    if sys.platform == "linux":
        return _linux()
    raise NotImplementedError("Worker measurements require Windows or Linux")
