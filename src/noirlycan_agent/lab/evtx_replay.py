"""Replay exported ``.evtx`` files (sandbox guest logs) through the engines.

Shared by ``noirlycan-agent replay`` and the Windows Sandbox orchestrator
(:mod:`noirlycan_agent.lab.wsb_sandbox`). Pipeline: Sysmon records ->
``parse_sysmon_xml`` -> SignatureEngine + Correlator (process/file context
and EID-8 primitives). Other channels (Security/PowerShell/Defender) become
generic :class:`TelemetryEvent` objects for the signature engine.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from noirlycan_agent.runtime.event_sink import JsonlWriter
from noirlycan_agent.runtime.pipeline import (
    emit_signature_findings,
    get_signature_engine,
    handle_network_event,
    print_finding,
)
from noirlycan_agent.sensors.evtx import iter_evtx_dir
from noirlycan_core.detection.correlator import Correlator
from noirlycan_core.models import (
    FileEvent,
    NetworkConnectionEvent,
    ProcessEvent,
    TelemetryEvent,
)
from noirlycan_core.storage.log_store import new_session_log_path
from noirlycan_core.trace.sysmon import (
    access_from_process_access,
    primitive_from_remote_thread,
)


def replay_evtx_dir(
    source: Path,
    *,
    minimum_score: int = 50,
    jsonl_path: Path | None = None,
    no_jsonl: bool = False,
    quiet: bool = False,
) -> dict[str, Any]:
    """Replay every ``*.evtx`` under ``source`` and return run statistics."""
    writer = JsonlWriter(
        None if no_jsonl else (jsonl_path or new_session_log_path())
    )
    logs_dir = writer.path.parent if writer.path is not None else None
    correlator = Correlator(minimum_score=minimum_score, logs_dir=logs_dir)
    engine = get_signature_engine()

    counts = {"events": 0, "signature_hits": 0, "findings": 0}
    per_file: dict[str, int] = {}
    for file, _xml, event in iter_evtx_dir(source):
        counts["events"] += 1
        per_file[file.name] = per_file.get(file.name, 0) + 1

        signature_findings = emit_signature_findings(engine, event, writer)
        counts["signature_hits"] += len(signature_findings)
        counts["findings"] += len(signature_findings)

        if isinstance(event, ProcessEvent):
            writer.write("sysmon", event)
            correlator.add_process(event)
        elif isinstance(event, FileEvent):
            writer.write("file", event)
            correlator.add_file(event)
        elif isinstance(event, NetworkConnectionEvent):
            writer.write("sysmon", event)
            handle_network_event(
                event, correlator, writer, signature_findings=signature_findings
            )
        elif isinstance(event, TelemetryEvent):
            writer.write("sysmon", event)
            correlator.note_sysmon_process_ref(event)
            access = access_from_process_access(event)
            if access is not None:
                correlator.add_process_access(access)
            primitive = primitive_from_remote_thread(event)
            if primitive is not None:
                writer.write("primitive", primitive)
                for finding in correlator.add_primitive(primitive):
                    counts["findings"] += 1
                    writer.write("finding", finding)
                    if not quiet:
                        print_finding(finding)

    writer.close()
    return {
        "events": counts["events"],
        "signature_hits": counts["signature_hits"],
        "findings": counts["findings"],
        "per_file": dict(sorted(per_file.items())),
        "log": str(writer.path) if writer.path is not None else None,
        "log_path": writer.path,
    }


def print_replay_summary(result: dict[str, Any], *, file: Any = None) -> None:
    out = file if file is not None else sys.stdout
    per_file = ", ".join(f"{k}={v}" for k, v in result["per_file"].items())
    print(
        f"[+] Replay complete: {result['events']} events "
        f"({per_file}), "
        f"{result['signature_hits']} signature hits, "
        f"{result['findings']} findings"
        + (f" -> {result['log']}" if result.get("log") else ""),
        file=out,
        flush=True,
    )
