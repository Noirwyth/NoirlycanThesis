r"""Replay exported ``.evtx`` files through the detection engines.

Sandbox/guest workflow: install Sysmon inside the analysis VM, run the
sample, export ``Microsoft-Windows-Sysmon/Operational`` (+ optionally the
Security and PowerShell-Operational channels) with ``wevtutil epl``, copy
the ``.evtx`` files to the host, and run::

    noirlycan-agent replay guest-logs\Sysmon.evtx --jsonl out.jsonl

Sysmon records reuse :func:`sysmon.parse_sysmon_xml` verbatim; events from
any *other* channel fall back to a generic :class:`TelemetryEvent` so the
post-exploitation signature engine can match Security EIDs (4624/4768/
4769/4662/5136 ...) when those channels are exported too.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path

from noirlycan_core.models import (
    EventSource,
    FileEvent,
    NetworkConnectionEvent,
    ProcessEvent,
    TelemetryEvent,
)
from noirlycan_agent.sensors.sysmon import (
    SysmonUnavailable,
    _load_win32evtlog,
    _parse_utc,
    parse_sysmon_xml,
)

EventUnion = TelemetryEvent | FileEvent | ProcessEvent | NetworkConnectionEvent

_CHANNEL_NAMES = {
    "Microsoft-Windows-Sysmon/Operational": "sysmon",
    "Security": "security",
    "Microsoft-Windows-PowerShell/Operational": "powershell",
    "Windows PowerShell": "powershell",
    "Microsoft-Windows-WinRM/Operational": "winrm",
    "Microsoft-Windows-WMI-Activity/Operational": "wmi",
}


def _generic_event(xml: str) -> TelemetryEvent | None:
    """Fallback wrapper for non-Sysmon records (Security/PS/WinRM channels)."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    event_id_node = root.find("./e:System/e:EventID", ns)
    channel_node = root.find("./e:System/e:Channel", ns)
    time_node = root.find("./e:System/e:TimeCreated", ns)
    if event_id_node is None or event_id_node.text is None:
        return None
    event_id = int(event_id_node.text)
    channel = (channel_node.text if channel_node is not None else "") or ""
    data: dict[str, str] = {"EventId": str(event_id)}
    for node in root.findall("./e:EventData/e:Data", ns) + root.findall(
        "./e:UserData//*", ns
    ):
        name = node.attrib.get("Name") or node.tag.rsplit("}", 1)[-1]
        if node.text:
            data[name] = node.text
    source_name = _CHANNEL_NAMES.get(channel, "sysmon" if "Sysmon" in channel else "security")
    source = EventSource.SYSMON if source_name == "sysmon" else EventSource.TRIAGE
    return TelemetryEvent(
        source=source,
        kind=f"{source_name}_eid_{event_id}",
        timestamp=_parse_utc(
            time_node.attrib.get("SystemTime") if time_node is not None else None
        ),
        pid=None,
        process_image=data.get("ProcessName") or data.get("NewProcessName"),
        data=data,
        event_id=event_id,
    )


def iter_evtx(path: Path) -> Iterator[tuple[str, EventUnion]]:
    """Yield ``(xml, event)`` pairs from an ``.evtx`` file."""
    win32evtlog = _load_win32evtlog()
    flags = win32evtlog.EvtQueryFilePath | win32evtlog.EvtQueryForwardDirection
    try:
        handle = win32evtlog.EvtQuery(str(path), flags, "*")
    except Exception as exc:  # pragma: no cover - needs a real file
        raise SysmonUnavailable(f"Cannot open {path}: {exc}") from exc
    while True:
        try:
            batch = win32evtlog.EvtNext(handle, 256)
        except Exception:
            break
        if not batch:
            break
        for record in batch:
            xml = win32evtlog.EvtRender(record, win32evtlog.EvtRenderEventXml)
            event = parse_sysmon_xml(xml) or _generic_event(xml)
            if event is not None:
                yield xml, event


def iter_evtx_dir(path: Path) -> Iterator[tuple[Path, str, EventUnion]]:
    """Yield ``(file, xml, event)`` for every ``*.evtx`` under a directory."""
    files = [path] if path.is_file() else sorted(path.glob("*.evtx"))
    for file in files:
        yield from ((file, xml, event) for xml, event in iter_evtx(file))
