from __future__ import annotations

import json
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from noirlycan_agent.lab.wsb_sandbox import (
    GUEST_IN,
    GUEST_OUT,
    build_logon_command,
    build_wsb_xml,
    run_sandbox,
    stage_run,
    wait_for_guest,
    write_summary_md,
)


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    path = tmp_path / "evil sample.exe"
    path.write_bytes(b"MZ" + b"\x00" * 62 + b"PE\x00\x00" + b"\xcc" * 256)
    return path


def _folder(config: ET.Element, host: str) -> dict[str, str]:
    for mf in config.findall("./MappedFolders/MappedFolder"):
        if mf.findtext("HostFolder") == host:
            return {
                "sandbox": mf.findtext("SandboxFolder"),
                "ro": mf.findtext("ReadOnly"),
            }
    raise AssertionError(f"mapped folder {host} not found")


def test_build_wsb_xml_layout(tmp_path: Path) -> None:
    in_dir, out_dir = tmp_path / "in", tmp_path / "out"
    xml = build_wsb_xml(in_dir, out_dir, "powershell.exe -File x.ps1")
    root = ET.fromstring(xml)

    assert root.tag == "Configuration"
    assert root.findtext("Networking") == "Disable"
    assert root.findtext("ClipboardRedirection") == "Disable"
    assert root.findtext("MemoryInMB") is None
    assert _folder(root, str(in_dir)) == {"sandbox": GUEST_IN, "ro": "true"}
    assert _folder(root, str(out_dir)) == {"sandbox": GUEST_OUT, "ro": "false"}
    assert "powershell.exe -File x.ps1" in (root.findtext("./LogonCommand/Command") or "")


def test_build_wsb_xml_network_and_memory(tmp_path: Path) -> None:
    root = ET.fromstring(
        build_wsb_xml(tmp_path / "i", tmp_path / "o", "cmd", networking=True, memory_mb=8192)
    )
    assert root.findtext("Networking") == "Enable"
    assert root.findtext("MemoryInMB") == "8192"


def test_build_logon_command() -> None:
    cmd = build_logon_command(
        sample_name="evil.exe", run_seconds=120, dll_export="DllMain", sample_args="-x"
    )
    assert "wsb_guest.ps1" in cmd
    assert '-SampleName "evil.exe"' in cmd
    assert "-RunSeconds 120" in cmd
    assert '-DllExport "DllMain"' in cmd
    assert '-SampleArgs "-x"' in cmd

    bare = build_logon_command(sample_name="a.exe", run_seconds=30)
    assert "DllExport" not in bare and "SampleArgs" not in bare


def test_stage_run_copies_inputs(tmp_path: Path, sample: Path) -> None:
    sysmon = tmp_path / "Sysmon64.exe"
    sysmon.write_bytes(b"sysmon")
    config = tmp_path / "sysmon-noirlycan.xml"
    config.write_text("<Sysmon/>", encoding="utf-8")

    run = stage_run(sample, tmp_path / "runs", sysmon_exe=sysmon, sysmon_config=config)

    assert (run.in_dir / sample.name).exists()
    assert (run.in_dir / "wsb_guest.ps1").exists()
    assert (run.in_dir / "Sysmon64.exe").exists()
    assert (run.in_dir / "sysmon-noirlycan.xml").exists()
    assert run.out_dir.is_dir()
    assert set(run.meta["staged"]) == {
        sample.name,
        "wsb_guest.ps1",
        "Sysmon64.exe",
        "sysmon-noirlycan.xml",
    }


def test_wait_for_guest_done(tmp_path: Path) -> None:
    (tmp_path / "done.flag").write_text("")
    assert wait_for_guest(tmp_path, None, deadline=time.time() + 30) == "done"


class _DeadProc:
    def poll(self):
        return 0


def test_wait_for_guest_closed_and_timeout(tmp_path: Path) -> None:
    assert wait_for_guest(tmp_path, _DeadProc(), deadline=9999999999) == "closed"
    assert wait_for_guest(tmp_path, None, deadline=0) == "timeout"


def test_run_sandbox_generate_only(tmp_path: Path, sample: Path) -> None:
    report = run_sandbox(sample, runs_root=tmp_path / "runs", launch=False, timeout_seconds=5)

    assert report["launch_status"] == "generated_only"
    assert Path(report["wsb"]).exists()
    run_dir = Path(report["run_dir"])
    assert (run_dir / "report.json").exists()
    assert (run_dir / "summary.md").exists()
    assert report["triage"]["sha256"]
    saved = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    assert saved["sample"] == str(sample.resolve())


def test_run_sandbox_missing_sample(tmp_path: Path) -> None:
    report = run_sandbox(tmp_path / "nope.exe", runs_root=tmp_path / "runs", launch=False)
    assert report["error"] == "sample not found"


def test_summary_md_renders(tmp_path: Path) -> None:
    report = {
        "sample": "x.exe",
        "run_dir": "runs/x-1",
        "launch_status": "done",
        "triage": {"sha256": "ab" * 8, "suspicious_reasons": ["pe_header"]},
        "guest": {"executed": True, "run_as": "x.exe", "evtx": ["sysmon.evtx"], "errors": []},
        "detection": {"events": 10, "findings": 1, "injection_detected": True, "max_score": 80},
    }
    out = tmp_path / "summary.md"
    write_summary_md(report, out)
    text = out.read_text(encoding="utf-8")
    assert "injection: **True**" in text
    assert "sysmon.evtx" in text
