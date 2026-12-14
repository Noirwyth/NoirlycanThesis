"""Load a raw ``.bin`` shellcode blob into *this* process and execute it.

Minimal detonation harness for samples that are not PE files (e.g. the
``RELUCTANT_FLOOZIE.bin`` lab shellcode): ``VirtualAlloc(RWX)`` ->
``RtlMoveMemory`` -> ``CreateThread`` — the same self-injection primitive
the detector watches. Everything happens inside this process so a Frida
monitor attached to it sees both the loader calls *and* whatever APIs the
shellcode itself calls (ws2_32 connect, file writes, ...).

The worker thread is force-terminated after ``--timeout`` seconds so a
long-running payload cannot outlive the analysis window.

Lab use only — do not point at untrusted binaries outside the VM.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
import threading
from ctypes import wintypes
from pathlib import Path

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_EXECUTE_READWRITE = 0x40
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x102

_k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

_k32.VirtualAlloc.restype = wintypes.LPVOID
_k32.VirtualAlloc.argtypes = [wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
_k32.RtlMoveMemory.restype = None
_k32.RtlMoveMemory.argtypes = [wintypes.LPVOID, wintypes.LPVOID, ctypes.c_size_t]
_k32.VirtualFree.restype = wintypes.BOOL
_k32.VirtualFree.argtypes = [wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD]
_k32.WaitForSingleObject.restype = wintypes.DWORD
_k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_k32.TerminateThread.restype = wintypes.BOOL
_k32.TerminateThread.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_k32.CloseHandle.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.GetLastError.restype = wintypes.DWORD

CreateThread = _k32.CreateThread
CreateThread.restype = wintypes.HANDLE
CreateThread.argtypes = [
    wintypes.LPVOID,  # lpThreadAttributes
    ctypes.c_size_t,  # dwStackSize
    wintypes.LPVOID,  # lpStartAddress
    wintypes.LPVOID,  # lpParameter
    wintypes.DWORD,  # dwCreationFlags
    ctypes.POINTER(wintypes.DWORD),  # lpThreadId
]


def run_shellcode(path: Path, timeout_seconds: int) -> dict[str, object]:
    data = path.read_bytes()
    if not data:
        return {"ok": False, "error": "empty file"}

    addr = _k32.VirtualAlloc(None, len(data), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    if not addr:
        return {"ok": False, "error": f"VirtualAlloc failed gle={_k32.GetLastError()}"}
    _k32.RtlMoveMemory(addr, data, len(data))

    tid = wintypes.DWORD(0)
    thread = CreateThread(None, 0, addr, None, 0, ctypes.byref(tid))
    if not thread:
        _k32.VirtualFree(addr, 0, MEM_RELEASE)
        return {"ok": False, "error": f"CreateThread failed gle={_k32.GetLastError()}"}

    wait = _k32.WaitForSingleObject(thread, max(1, timeout_seconds) * 1000)
    state = "exited" if wait == WAIT_OBJECT_0 else ("timeout" if wait == WAIT_TIMEOUT else f"wait_err_{wait}")
    if wait != WAIT_OBJECT_0:
        _k32.TerminateThread(thread, 0)
    _k32.CloseHandle(thread)
    return {
        "ok": True,
        "shellcode": str(path),
        "bytes": len(data),
        "rwx_addr": hex(addr),
        "thread_id": tid.value,
        "wait": state,
    }


def main(argv: list[str] | None = None) -> int:
    if sys.platform != "win32":
        print("shellcode_runner is Windows-only", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(prog="python -m noirlycan_agent.lab.shellcode_runner")
    parser.add_argument("path", type=Path, help="Raw shellcode blob (.bin)")
    parser.add_argument("--timeout", type=int, default=90, help="Max seconds to let the thread run")
    args = parser.parse_args(argv)
    result = run_shellcode(args.path, args.timeout)
    print("SC_RUNNER " + json.dumps(result), flush=True)
    # keep the process alive briefly so monitors can drain queued events
    threading.Event().wait(2)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
