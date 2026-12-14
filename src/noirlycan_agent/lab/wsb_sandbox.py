"""Disposable Windows Sandbox orchestration for single-sample analysis.

Host-side flow of ``noirlycan-agent sandbox <file>``:

1. stage ``logs/sandbox_runs/<sample>-<ts>/{in,out}`` — ``in`` is mapped
   read-only into the guest, ``out`` is writable and receives artefacts
2. write ``run.wsb`` (mapped folders + ``LogonCommand`` -> wsb_guest.ps1)
3. launch ``WindowsSandbox.exe`` and poll ``out\\done.flag``
4. static-triage the sample, then replay ``out\\evtx\\*.evtx`` through the
   detection engines (same path as ``noirlycan-agent replay``)
5. write ``report.json`` + ``summary.md`` inside the run directory

Requires Windows 10/11 Pro+ with the *Windows Sandbox* optional feature
enabled. Networking is disabled by default (``--network`` re-enables).
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from noirlycan_core.analysis.session_analytics import analyze_session
from noirlycan_core.storage.log_store import ensure_logs_dir, find_project_root

GUEST_IN = r"C:\NoirlycanSandbox\in"
GUEST_OUT = r"C:\NoirlycanSandbox\out"
DEFAULT_WAIT_EXTRA_SECONDS = 240
_MAX_DROPPED_MB = 64


@dataclass
class SandboxRun:
    """Staged host-side directories for one sandbox run."""

    run_dir: Path
    in_dir: Path
    out_dir: Path
    wsb_path: Path
    meta: dict[str, Any] = field(default_factory=dict)


def find_windows_sandbox_exe() -> Path | None:
    candidates = [
        Path(r"C:\Windows\System32\WindowsSandbox.exe"),
        Path(r"C:\Windows\Sysnative\WindowsSandbox.exe"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    which = shutil.which("WindowsSandbox.exe")
    return Path(which) if which else None


def _sanitize(name: str) -> str:
    return "".join(c if (c.isalnum() or c in "-_") else "_" for c in name)[:60]


def stage_run(
    sample: Path,
    runs_root: Path,
    *,
    sysmon_exe: Path | None = None,
    sysmon_config: Path | None = None,
    extra_files: list[Path] | None = None,
    tag: str = "",
) -> SandboxRun:
    """Create ``<runs_root>/<sample>-<ts>/{in,out}`` and copy inputs.

    ``extra_files`` are staged next to the sample inside ``in/`` — needed
    when the sample expects companion payloads beside its exe (e.g. the
    edu_beacon_lab loader needs lab_msgbox.dll / lab_payload.exe /
    lab_victim.exe).
    """
    stamp = time.strftime("%Y%m%d-%H%M%S")
    suffix = f"-{_sanitize(tag)}" if tag else ""
    run_dir = runs_root / f"{_sanitize(sample.stem)}{suffix}-{stamp}"
    in_dir = run_dir / "in"
    out_dir = run_dir / "out"
    in_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(sample, in_dir / sample.name)

    guest_script = Path(__file__).with_name("wsb_guest.ps1")
    shutil.copy2(guest_script, in_dir / "wsb_guest.ps1")

    staged: list[str] = [sample.name, "wsb_guest.ps1"]
    for extra in extra_files or []:
        if extra.exists() and extra.name not in staged:
            shutil.copy2(extra, in_dir / extra.name)
            staged.append(extra.name)
    if sysmon_exe is not None and sysmon_exe.exists():
        shutil.copy2(sysmon_exe, in_dir / "Sysmon64.exe")
        staged.append("Sysmon64.exe")
    if sysmon_config is not None and sysmon_config.exists():
        shutil.copy2(sysmon_config, in_dir / "sysmon-noirlycan.xml")
        staged.append("sysmon-noirlycan.xml")

    return SandboxRun(
        run_dir=run_dir,
        in_dir=in_dir,
        out_dir=out_dir,
        wsb_path=run_dir / "run.wsb",
        meta={"staged": staged},
    )


def build_logon_command(
    *,
    sample_name: str,
    sample_args: str = "",
    dll_export: str = "",
    run_seconds: int = 90,
    guest_in: str = GUEST_IN,
    guest_out: str = GUEST_OUT,
) -> str:
    """PowerShell invocation staged as the .wsb LogonCommand."""
    parts = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy Bypass",
        "-WindowStyle Hidden",
        f'-File "{guest_in}\\wsb_guest.ps1"',
        f'-InDir "{guest_in}"',
        f'-OutDir "{guest_out}"',
        f'-SampleName "{sample_name}"',
        f"-RunSeconds {int(run_seconds)}",
    ]
    if sample_args:
        parts.append(f'-SampleArgs "{sample_args}"')
    if dll_export:
        parts.append(f'-DllExport "{dll_export}"')
    return " ".join(parts)


def build_wsb_xml(
    in_dir: Path,
    out_dir: Path,
    logon_command: str,
    *,
    networking: bool = False,
    memory_mb: int = 0,
    guest_in: str = GUEST_IN,
    guest_out: str = GUEST_OUT,
) -> str:
    """Render the .wsb configuration (XML) for one run."""
    config = ET.Element("Configuration")
    ET.SubElement(config, "VGpu").text = "Default"
    ET.SubElement(config, "Networking").text = "Enable" if networking else "Disable"
    if memory_mb and memory_mb > 0:
        ET.SubElement(config, "MemoryInMB").text = str(int(memory_mb))
    # lock down convenience redirections: nothing should leak out of the guest
    ET.SubElement(config, "ClipboardRedirection").text = "Disable"
    ET.SubElement(config, "PrinterRedirection").text = "Disable"
    ET.SubElement(config, "AudioInput").text = "Disable"
    ET.SubElement(config, "VideoInput").text = "Disable"

    folders = ET.SubElement(config, "MappedFolders")
    for host, guest, ro in ((in_dir, guest_in, True), (out_dir, guest_out, False)):
        mapped = ET.SubElement(folders, "MappedFolder")
        ET.SubElement(mapped, "HostFolder").text = str(host)
        ET.SubElement(mapped, "SandboxFolder").text = guest
        ET.SubElement(mapped, "ReadOnly").text = "true" if ro else "false"

    logon = ET.SubElement(config, "LogonCommand")
    ET.SubElement(logon, "Command").text = logon_command
    ET.indent(config, space="  ")
    return ET.tostring(config, encoding="unicode", xml_declaration=True)


def _default_sysmon_config() -> Path | None:
    candidate = find_project_root() / "configs" / "sysmon-noirlycan.xml"
    return candidate if candidate.exists() else None


def _default_sysmon_exe() -> Path | None:
    candidate = find_project_root() / "Sysmon" / "Sysmon64.exe"
    return candidate if candidate.exists() else None


def wait_for_guest(
    out_dir: Path,
    proc: subprocess.Popen[Any] | None,
    deadline: float,
    *,
    poll_seconds: float = 2.0,
) -> str:
    """Poll for ``done.flag``; returns ``done`` / ``closed`` / ``timeout``."""
    status_file = out_dir / "status.json"
    last_phase = ""
    while time.time() < deadline:
        if (out_dir / "done.flag").exists():
            return "done"
        if proc is not None and proc.poll() is not None:
            # sandbox window closed before the guest script finished
            if (out_dir / "done.flag").exists():
                return "done"
            return "closed"
        try:
            phase = json.loads(status_file.read_text(encoding="utf-8"))["phase"]
        except (OSError, json.JSONDecodeError, KeyError):
            phase = ""
        if phase and phase != last_phase:
            print(f"    [guest] {phase}", flush=True)
            last_phase = phase
        time.sleep(poll_seconds)
    return "timeout"


def write_summary_md(report: dict[str, Any], path: Path) -> None:
    triage = report.get("triage") or {}
    guest = report.get("guest") or {}
    det = report.get("detection") or {}
    lines = [
        "# Noirlycan sandbox report",
        "",
        f"- sample: `{report.get('sample')}` (sha256 `{triage.get('sha256')}`)",
        f"- run dir: `{report.get('run_dir')}`",
        f"- launch status: {report.get('launch_status')}",
    ]
    if guest:
        lines += [
            f"- executed: {guest.get('executed')} via `{guest.get('run_as')}`"
            f" (pid {guest.get('pid')}, exit {guest.get('exit_code')})",
            f"- guest elevated: {guest.get('elevated')} | sysmon installed:"
            f" {guest.get('sysmon_installed')} | defender events delta:"
            f" {guest.get('defender_hits')}",
        ]
    if det:
        lines += [
            "",
            "## Detection",
            "",
            f"- replay events: {det.get('events')} | findings: {det.get('findings')}"
            f" | injection: **{det.get('injection_detected')}**"
            f" | max score: {det.get('max_score')}",
            f"- techniques: `{json.dumps(det.get('techniques') or {}, sort_keys=True)}`",
            f"- session log: `{det.get('session')}`",
        ]
        if det.get("skipped"):
            lines.append(f"- note: {det['skipped']}")
    if guest:
        lines += [
            "",
            "## Artefacts",
            "",
            f"- evtx: {', '.join(guest.get('evtx') or []) or 'none'}",
            f"- screenshots: {', '.join(guest.get('screenshots') or []) or 'none'}",
            f"- dropped files: {len(guest.get('dropped') or [])}",
            f"- errors: {len(guest.get('errors') or [])}",
        ]
    if guest.get("errors"):
        lines += ["", "## Guest errors", ""]
        lines += [f"- `{e}`" for e in guest["errors"]]
    if guest.get("local"):
        lines += [
            "",
            "> Local run: detonated on the host under Frida (no sandbox isolation).",
        ]
    if triage.get("suspicious_reasons"):
        lines += ["", "## Static triage", ""]
        lines += [f"- `{r}`" for r in triage["suspicious_reasons"]]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def split_cmdline(args: str) -> list[str]:
    """Split ``--args`` the way a Windows child parses it (CommandLineToArgvW).

    POSIX shlex would eat backslashes inside quoted Windows paths
    (``"D:\\dir\\x.bin"`` -> ``D:dirx.bin``) — this keeps them intact.
    """
    args = args.strip()
    if not args:
        return []
    if os.name != "nt":  # pragma: no cover - non-Windows fallback
        import shlex

        return shlex.split(args)
    shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    argc = ctypes.c_int(0)
    argv = shell32.CommandLineToArgvW(args, ctypes.byref(argc))
    if not argv:
        return []
    try:
        return [argv[i] for i in range(argc.value)]
    finally:
        ctypes.windll.kernel32.LocalFree(argv)  # type: ignore[attr-defined]


def _local_target(
    sample: Path,
    sample_args: str,
    dll_export: str,
    timeout_seconds: int,
) -> tuple[Path, list[str]]:
    """Resolve what to spawn for a local detonation.

    - ``.bin`` shellcode -> run through ``shellcode_runner`` in this venv's
      python.exe so Frida observes the in-process loader + payload APIs
    - ``.dll`` + ``--dll-export`` -> ``rundll32.exe dll,Export``
    - everything else -> the file itself
    """
    suffix = sample.suffix.lower()
    extra = [a for a in split_cmdline(sample_args) if a.strip()]
    if suffix == ".bin":
        return Path(sys.executable), [
            "-m",
            "noirlycan_agent.lab.shellcode_runner",
            str(sample),
            "--timeout",
            str(timeout_seconds),
        ]
    if suffix == ".dll" and dll_export:
        rundll = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "rundll32.exe"
        return rundll, [f"{sample},{dll_export}", *extra]
    return sample, extra


def _kill_tree(pid: int) -> bool:
    completed = subprocess.run(
        ["taskkill", "/PID", str(pid), "/T", "/F"],
        capture_output=True,
        check=False,
    )
    return completed.returncode == 0


def _pktmon_start(etl_path: Path) -> bool:
    """Start a full-packet TCP capture (requires an elevated shell)."""
    def _run(*argv: str) -> bool:
        c = subprocess.run(["pktmon", *argv], capture_output=True, check=False)
        return c.returncode == 0

    _run("filter", "remove")  # clear stale filters; ok if none exist
    _run("filter", "add", "noirlycan_tcp", "-t", "TCP")
    return _run(
        "start", "--capture", "--pkt-size", "0", "--comp", "nics",
        "--file-name", str(etl_path), "--file-size", "250",
    )


def _pktmon_stop_convert(etl_path: Path) -> Path | None:
    subprocess.run(["pktmon", "stop"], capture_output=True, check=False)
    pcapng = etl_path.with_suffix(".pcapng")
    c = subprocess.run(
        ["pktmon", "etl2pcap", str(etl_path), "--out", str(pcapng)],
        capture_output=True, check=False,
    )
    return pcapng if c.returncode == 0 and pcapng.exists() else None


def run_local(
    sample: Path,
    *,
    runs_root: Path | None = None,
    timeout_seconds: int = 90,
    sample_args: str = "",
    dll_export: str = "",
    tag: str = "",
    minimum_score: int = 50,
    pcap: bool = False,
) -> dict[str, Any]:
    """Detonate on the host under Frida — same report shape, no WSB.

    The spawned process tree is force-killed after the timeout window so
    the payload cannot outlive the analysis. Session JSONL lands in the
    run directory next to report.json / summary.md.
    """
    sample = sample.expanduser().resolve()
    report: dict[str, Any] = {
        "tool": "wsb_sandbox_local",
        "sample": str(sample),
        "sample_args": sample_args,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    if not sample.exists():
        report["error"] = "sample not found"
        return report

    root = runs_root or (ensure_logs_dir() / "sandbox_runs")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    suffix = f"-{_sanitize(tag)}" if tag else ""
    run_dir = root / f"{_sanitize(sample.stem)}{suffix}-{stamp}"
    run_dir.mkdir(parents=True, exist_ok=True)
    report["run_dir"] = str(run_dir)
    report["launch_status"] = "local"

    try:
        import dataclasses

        from noirlycan_agent.runtime.triage import triage_file

        report["triage"] = dataclasses.asdict(triage_file(str(sample), quick=True))
    except Exception as exc:  # pragma: no cover - defensive
        report["triage"] = {"error": str(exc)}

    target, argv = _local_target(sample, sample_args, dll_export, timeout_seconds)
    print(f"[+] local detonation: {target} {' '.join(argv)}", flush=True)

    from noirlycan_agent.lab.batch_runner import run_sample_analysis

    pcap_etl = run_dir / "capture.etl"
    capturing = pcap and _pktmon_start(pcap_etl)
    if pcap and not capturing:
        report.setdefault("warnings", []).append(
            "pktmon start failed — run the sandbox from an elevated shell")
    try:
        result = run_sample_analysis(
            target,
            timeout_seconds=timeout_seconds,
            watch_sysmon=True,
            minimum_score=minimum_score,
            logs_dir=run_dir,
            sample_args=argv,
            cwd=sample.parent,
        )
    finally:
        pcapng = _pktmon_stop_convert(pcap_etl) if capturing else None
    pid = result.get("spawn_pid")
    killed = _kill_tree(int(pid)) if isinstance(pid, int) else False
    report["guest"] = {
        "local": True,
        "executed": result.get("spawn_pid") is not None and not result.get("error"),
        "run_as": " ".join([str(target), *argv]),
        "pid": pid,
        "killed": killed,
        "pcap": str(pcapng) if pcapng else None,
        "errors": [result["error"]] if result.get("error") else [],
    }
    detection = {k: v for k, v in result.items() if k not in {"sample"}}
    detection["session"] = result.get("path")
    detection["detonated"] = str(sample)
    report["detection"] = detection

    write_summary_md(report, run_dir / "summary.md")
    (run_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, default=str), encoding="utf-8"
    )
    print(f"[+] report -> {run_dir / 'report.json'}", flush=True)
    return report


def run_sandbox(
    sample: Path,
    *,
    runs_root: Path | None = None,
    timeout_seconds: int = 90,
    wait_seconds: int | None = None,
    memory_mb: int = 0,
    network: bool = False,
    sysmon_exe: Path | None = None,
    sysmon_config: Path | None = None,
    no_sysmon: bool = False,
    sample_args: str = "",
    dll_export: str = "",
    extra_files: list[Path] | None = None,
    tag: str = "",
    minimum_score: int = 50,
    replay: bool = True,
    launch: bool = True,
) -> dict[str, Any]:
    """Stage, launch (optionally) and collect one Windows Sandbox run."""
    sample = sample.expanduser().resolve()
    report: dict[str, Any] = {
        "tool": "wsb_sandbox",
        "sample": str(sample),
        "sample_args": sample_args,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    if not sample.exists():
        report["error"] = "sample not found"
        return report

    root = runs_root or (ensure_logs_dir() / "sandbox_runs")
    if not no_sysmon:
        sysmon_exe = sysmon_exe or _default_sysmon_exe()
        sysmon_config = sysmon_config or _default_sysmon_config()
    run = stage_run(
        sample,
        root,
        sysmon_exe=sysmon_exe,
        sysmon_config=sysmon_config,
        extra_files=extra_files,
        tag=tag,
    )
    report["run_dir"] = str(run.run_dir)
    report["staged"] = run.meta["staged"]

    logon_command = build_logon_command(
        sample_name=sample.name,
        sample_args=sample_args,
        dll_export=dll_export,
        run_seconds=timeout_seconds,
    )
    wsb_xml = build_wsb_xml(
        run.in_dir,
        run.out_dir,
        logon_command,
        networking=network,
        memory_mb=memory_mb,
    )
    run.wsb_path.write_text(wsb_xml, encoding="utf-8")
    report["wsb"] = str(run.wsb_path)
    report["networking"] = network
    report["memory_mb"] = memory_mb or None
    report["launch_status"] = "generated_only"

    # static triage never depends on the guest
    try:
        import dataclasses

        from noirlycan_agent.runtime.triage import triage_file

        report["triage"] = dataclasses.asdict(triage_file(str(sample), quick=True))
    except Exception as exc:  # pragma: no cover - defensive
        report["triage"] = {"error": str(exc)}

    if not launch:
        write_summary_md(report, run.run_dir / "summary.md")
        (run.run_dir / "report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
        )
        return report

    sandbox_exe = find_windows_sandbox_exe()
    if sandbox_exe is None:
        report["launch_status"] = "unavailable"
        report["error"] = (
            "WindowsSandbox.exe not found — enable the 'Windows Sandbox' "
            "optional feature (Windows 10/11 Pro+)"
        )
        write_summary_md(report, run.run_dir / "summary.md")
        (run.run_dir / "report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
        )
        return report

    print(f"[+] launching {sandbox_exe} {run.wsb_path}", flush=True)
    proc = subprocess.Popen([str(sandbox_exe), str(run.wsb_path)])
    deadline = time.time() + (
        wait_seconds if wait_seconds is not None else timeout_seconds + DEFAULT_WAIT_EXTRA_SECONDS
    )
    status = wait_for_guest(run.out_dir, proc, deadline)
    report["launch_status"] = status
    if proc.poll() is None:
        time.sleep(2)  # let mapped-folder writes settle before teardown
        proc.kill()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover
            pass

    guest_report_path = run.out_dir / "guest_report.json"
    guest: dict[str, Any] = {}
    if guest_report_path.exists():
        try:
            guest = json.loads(guest_report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            guest = {"errors": [f"guest_report unreadable: {exc}"]}
    else:
        guest = {"errors": ["guest produced no report (status=%s)" % status]}
    report["guest"] = guest

    evtx_dir = run.out_dir / "evtx"
    if replay and evtx_dir.is_dir() and any(evtx_dir.glob("*.evtx")):
        from noirlycan_agent.lab.evtx_replay import print_replay_summary, replay_evtx_dir

        session_log = run.run_dir / "session.jsonl"
        try:
            result = replay_evtx_dir(
                evtx_dir,
                minimum_score=minimum_score,
                jsonl_path=session_log,
            )
            print_replay_summary(result)
            detection: dict[str, Any] = {
                "events": result["events"],
                "findings": result["findings"],
                "signature_hits": result["signature_hits"],
                "per_file": result["per_file"],
                "session": str(session_log),
            }
            try:
                detection.update(analyze_session(session_log))
            except Exception as exc:  # pragma: no cover - defensive
                detection["analysis_error"] = str(exc)
            report["detection"] = detection
        except Exception as exc:
            report["detection"] = {"error": str(exc)}
    else:
        report["detection"] = {
            "skipped": "no .evtx exported"
            if replay
            else "replay disabled (--no-replay)"
        }

    write_summary_md(report, run.run_dir / "summary.md")
    (run.run_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, default=str), encoding="utf-8"
    )
    print(f"[+] report -> {run.run_dir / 'report.json'}", flush=True)
    return report
