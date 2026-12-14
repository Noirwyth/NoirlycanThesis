"""Sensor events → detector: the per-tick plumbing shared by the collector and batch runs."""

from __future__ import annotations

import fnmatch
import queue
import sys
from collections.abc import Callable
from pathlib import Path

from noirlycan_core.extensions.evasion import evasion_signal_from_payload
from noirlycan_core.extensions.network_policy import is_external_beacon_candidate
from noirlycan_core.trace.sysmon import access_from_process_access, primitive_from_remote_thread
from noirlycan_core.models import (
    EvasionSignalEvent,
    MemoryPrimitive,
    FileEvent,
    Finding,
    NetworkConnectionEvent,
    ProcessEvent,
    TelemetryEvent,
)
from noirlycan_core.detection.correlator import Correlator, NETWORK_WATCH_MIN_SCORE
from noirlycan_core.detection.signatures import SignatureEngine, match_event
from noirlycan_core.runtime.agent_policy import load_agent_policy
from noirlycan_agent.sensors.frida_monitor import (
    FridaInjectionMonitor,
    FridaUnavailable,
    runtime_event_to_network,
    runtime_event_to_primitive,
    runtime_event_to_process,
)
from noirlycan_agent.sensors.sysmon import (
    SYSMON_ACCESS_HINT,
    SYSMON_INSTALL_HINT,
    SysmonPoller,
    SysmonUnavailable,
)
from noirlycan_agent.sensors.tcp_watch import TcpWatchPoller
from noirlycan_agent.sensors.wfp_watch import WfpPoller
from noirlycan_agent.runtime.commands import terminate
from noirlycan_agent.runtime.event_sink import EventSink

_signature_engine: SignatureEngine | None = None
_signature_engine_loaded = False


def get_signature_engine() -> SignatureEngine | None:
    """Shared post-exploitation signature engine (lazy, YAML-backed).

    Returns ``None`` when ``postex_rules.yaml`` is absent/empty so collectors
    keep working on a rules-less install.
    """
    global _signature_engine, _signature_engine_loaded
    if not _signature_engine_loaded:
        _signature_engine_loaded = True
        engine = SignatureEngine()
        _signature_engine = engine if engine.rules else None
    return _signature_engine


def emit_signature_findings(
    engine: SignatureEngine | None,
    event: object,
    writer: EventSink,
) -> list[Finding]:
    findings = list(match_event(engine, event))
    for finding in findings:
        writer.write("finding", finding)
        print_finding(finding)
    return findings


def print_finding(finding: Finding) -> None:
    print(
        f"[{finding.severity.value.upper()}:{finding.score}] "
        f"{finding.title}: {finding.description}"
    )
    if finding.technique:
        print(
            f"  Technique: {finding.technique} "
            f"({finding.technique_confidence or 'unknown'} confidence)"
        )
    evidence = finding.evidence or {}
    if evidence.get("payload_kind"):
        print(f"  Payload: {evidence['payload_kind']}")
    if evidence.get("execution_confirmed") is False:
        print("  Execution confirmed: no")
        if evidence.get("context_read_evidence"):
            print(f"  Context read APIs: {', '.join(evidence['context_read_evidence'])}")
        if evidence.get("missing_execution_transfer"):
            print("  Missing execution transfer: yes")
    elif evidence.get("execution_confirmed"):
        print(f"  Execution confirmed: yes ({', '.join(evidence.get('execution_evidence', []))})")
    if finding.is_recursive and finding.injection_chain:
        print(f"  Recursive chain ({finding.chain_depth} hops): {finding.injection_chain}")
    if finding.target_image or finding.target_pid is not None:
        target_label = finding.target_image or "unknown image"
        pid_label = finding.target_pid if finding.target_pid is not None else "-"
        print(f"  Injection target: {target_label} (pid={pid_label})")
    print("  APIs:", ", ".join(sorted({primitive.api for primitive in finding.primitives})))
    kernel_flags = [flag for flag in ("direct_syscall", "unbacked_caller", "hook_bypass_suspected") if evidence.get(flag)]
    if kernel_flags:
        print(f"  Kernel evidence: {', '.join(kernel_flags)} (sensors: {', '.join(evidence.get('sensors', []))})")
    if finding.related_file:
        print(f"  Related file: {finding.related_file.path}")
    if finding.score >= 70 and finding.target_pid is not None:
        print(
            f"  Network watch enabled for PID {finding.target_pid} "
            f"(WFP audit + TCP table + Sysmon EID 3)"
        )
    if finding.network_connections:
        print(f"  Network ({len(finding.network_connections)} connections):")
        for conn in finding.network_connections[-5:]:
            status = "OK" if conn.get("succeeded") else "FAIL"
            print(
                f"    -> {conn.get('destination', '?')} "
                f"[{conn.get('protocol', '?')}] {status} "
                f"(via {conn.get('source', '?')})"
            )


def create_sysmon_or_none(watch_sysmon: bool) -> SysmonPoller | None:
    if not watch_sysmon:
        return None
    sysmon = SysmonPoller()
    try:
        list(sysmon.poll_once())
    except SysmonUnavailable as exc:
        print(f"[!] Sysmon unavailable: {exc}", file=sys.stderr)
        if "access denied" in str(exc).lower():
            print(f"[!] {SYSMON_ACCESS_HINT}", file=sys.stderr)
        else:
            print(f"[!] {SYSMON_INSTALL_HINT}", file=sys.stderr)
        print("[!] Continuing without Sysmon (Frida-only if attached).", file=sys.stderr)
        return None
    except Exception as exc:
        print(f"[!] Sysmon unavailable: {exc}", file=sys.stderr)
        print(f"[!] {SYSMON_ACCESS_HINT}", file=sys.stderr)
        print("[!] Continuing without Sysmon (Frida-only if attached).", file=sys.stderr)
        return None
    return sysmon


def create_monitor_or_none(logs_dir: Path | str | None = None) -> FridaInjectionMonitor | None:
    try:
        policy = load_agent_policy(logs_dir)
        return FridaInjectionMonitor(policy=policy)
    except FridaUnavailable as exc:
        print(f"[!] Frida unavailable: {exc}", file=sys.stderr)
        return None


_attach_failed_images: set[str] = set()
"""Images whose auto-attach already failed once — repeat failures stay silent."""

_DEFAULT_ATTACH_DENY: tuple[str, ...] = (
    "frida-*",
    "python*.exe",
    "noirlycan*",
    "conhost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "msmpeng.exe",
    "mssense.exe",
    "svchost.exe",
    "searchindexer.exe",
    "runtimebroker.exe",
)


def safe_attach(
    monitor: FridaInjectionMonitor,
    pid: int,
    image: str = "",
    quiet_repeats: bool = False,
) -> None:
    try:
        monitor.attach(pid)
        print(f"[+] Frida attached to PID {pid}")
    except Exception as exc:
        key = image.lower() or str(pid)
        if quiet_repeats and key in _attach_failed_images:
            return
        _attach_failed_images.add(key)
        print(f"[!] Could not attach to PID {pid}: {exc}", file=sys.stderr)


def should_auto_attach(event: ProcessEvent, deny_images: list[str] | None = None) -> bool:
    if not event.image:
        return False
    suffix = Path(event.image).suffix.lower()
    if suffix not in {".exe", ".dll", ".scr", ".com"}:
        return False
    name = Path(event.image).name.lower()
    for pattern in _DEFAULT_ATTACH_DENY if deny_images is None else deny_images:
        if fnmatch.fnmatch(name, pattern):
            return False
    image = event.image.lower()
    if "\\windows\\system32\\" in image and not event.parent_image:
        return False
    return True


def handle_network_event(
    event: NetworkConnectionEvent,
    correlator: Correlator,
    writer: EventSink,
    signature_findings: list[Finding] | None = None,
    kill_on_beacon: bool = False,
) -> None:
    if signature_findings:
        # A c2-* signature fired on this very connection — arm the watch on
        # the source pid so the beacon stream is captured, not dropped by
        # the gate that should be recording it.
        if any(f.score >= NETWORK_WATCH_MIN_SCORE for f in signature_findings):
            correlator.arm_network_watch(event.pid, event.timestamp)
    watched, enriched_finding = correlator.add_network_connection(event)
    if watched is None:
        return
    writer.write("network", watched)
    if enriched_finding is not None:
        writer.write("finding", enriched_finding)
    policy = correlator.reload_agent_policy()
    beacon_enabled = policy.beacon if policy is not None else True
    allowlist = policy.allowlist if policy is not None else None
    include_private = bool(getattr(policy, "beacon_private", False))
    if is_external_beacon_candidate(
        watched.destination_ip,
        watched.destination_hostname,
        enabled=beacon_enabled,
        allowlist=allowlist,
        include_private=include_private,
    ):
        print(
            f"[NETWORK:BEACON?] PID {watched.pid} "
            f"({watched.image or 'unknown'}) -> {watched.endpoint} "
            f"via {watched.protocol or 'unknown'}",
            flush=True,
        )
        if enriched_finding is not None:
            print(
                f"  ^ Linked to finding: [{enriched_finding.severity.value.upper()}:{enriched_finding.score}] "
                f"{enriched_finding.actor_image or 'loader'} -> "
                f"{enriched_finding.target_image or 'beacon'} -> "
                f"{watched.endpoint}",
                flush=True,
            )
        if kill_on_beacon and watched.pid not in _KILLED_BEACON_PIDS:
            _KILLED_BEACON_PIDS.add(watched.pid)
            try:
                ok, reason = terminate(watched.pid, expected_image=watched.image)
            except Exception as exc:  # noqa: BLE001 - a failed kill must not stall the drain
                ok, reason = False, f"kill error: {exc}"
            writer.write(
                "response",
                {
                    "action": "kill_on_beacon",
                    "pid": watched.pid,
                    "image": watched.image,
                    "endpoint": watched.endpoint,
                    "ok": ok,
                    "reason": reason,
                },
            )
            if ok:
                print(
                    f"[KILL] PID {watched.pid} ({watched.image or 'unknown'}) "
                    f"terminated after beacon connect -> {watched.endpoint}",
                    flush=True,
                )
            else:
                print(f"[!] Kill PID {watched.pid} failed: {reason}", file=sys.stderr, flush=True)
    else:
        print(
            f"[NETWORK] PID {watched.pid} "
            f"({watched.image or 'unknown'}) -> {watched.endpoint}"
        )


_KILLED_BEACON_PIDS: set[int] = set()
"""PIDs already terminated by --kill-on-beacon; avoids repeat taskkill spam."""


def runtime_event_to_evasion(runtime_event) -> EvasionSignalEvent | None:
    signal = evasion_signal_from_payload(runtime_event.payload)
    if signal is None:
        return None
    return EvasionSignalEvent(
        timestamp=signal.timestamp,
        kind=signal.kind.value,
        api=signal.api,
        pid=signal.pid,
        image=signal.image,
        details=signal.details,
    )


FileEventHandler = Callable[[FileEvent], None]
ProcessEventHandler = Callable[[ProcessEvent], None]

# Rare kernel events worth keeping verbatim. EID 10 (ProcessAccess) is left out:
# it was half of all log bytes on real sessions and only its distilled form
# (ProcessAccessEvent → finding evidence) is needed.
RAW_SYSMON_KINDS = frozenset({"sysmon_eid_8", "sysmon_eid_22", "sysmon_eid_23", "sysmon_eid_26"})


def process_sysmon_batch(
    sysmon: SysmonPoller,
    correlator: Correlator,
    writer: EventSink,
    monitor: FridaInjectionMonitor | None,
    auto_attach: bool,
    *,
    file_handler: FileEventHandler | None = None,
    process_handler: ProcessEventHandler | None = None,
    max_events: int = 200,
    raw_events: bool = False,
    kill_on_beacon: bool = False,
) -> int:
    try:
        events = list(sysmon.poll_once(max_events=max_events))
    except SysmonUnavailable as exc:
        print(f"[!] Sysmon unavailable: {exc}", file=sys.stderr)
        return 0
    engine = get_signature_engine()
    for event in events:
        signature_findings = emit_signature_findings(engine, event, writer)
        if isinstance(event, FileEvent):
            if file_handler is not None:
                file_handler(event)
            elif event.path:
                writer.write("file", event)
                correlator.add_file(event)
        elif isinstance(event, ProcessEvent):
            writer.write("sysmon", event)
            correlator.add_process(event)
            if process_handler is not None:
                process_handler(event)
            if auto_attach and monitor is not None and should_auto_attach(event):
                safe_attach(monitor, event.pid, image=event.image, quiet_repeats=True)
        elif isinstance(event, NetworkConnectionEvent):
            if not signature_findings and event.pid not in correlator.network_watch_pids(
                event.timestamp
            ):
                continue
            handle_network_event(
                event,
                correlator,
                writer,
                signature_findings=signature_findings,
                kill_on_beacon=kill_on_beacon,
            )
        elif isinstance(event, TelemetryEvent):
            correlator.note_sysmon_process_ref(event)
            if raw_events or event.kind in RAW_SYSMON_KINDS:
                writer.write("sysmon", event)
            access = access_from_process_access(event)
            if access is not None:
                correlator.add_process_access(access)
            primitive = primitive_from_remote_thread(event)
            if primitive is not None:
                feed_primitive(primitive, correlator, writer)
    return len(events)


def drain_tcp_watch(
    tcp_poller: TcpWatchPoller,
    correlator: Correlator,
    writer: EventSink,
    *,
    kill_on_beacon: bool = False,
) -> None:
    watched = correlator.network_watch_pids()
    if not watched:
        return
    for event in tcp_poller.poll(watched):
        handle_network_event(event, correlator, writer, kill_on_beacon=kill_on_beacon)


def drain_wfp_watch(
    wfp_poller: WfpPoller,
    correlator: Correlator,
    writer: EventSink,
    *,
    kill_on_beacon: bool = False,
) -> None:
    watched = correlator.network_watch_pids()
    if not watched:
        return
    for event in wfp_poller.poll(watched):
        handle_network_event(event, correlator, writer, kill_on_beacon=kill_on_beacon)


_EVASION_EMIT_INTERVAL = 30.0  # seconds between repeats of the same signal
_evasion_windows: dict[tuple[str, str, str], tuple[float, int]] = {}


def _evasion_emit_allowed(event: EvasionSignalEvent) -> bool:
    """Rate-limit repeated evasion signals per (image, kind, api).

    Interpreters and runtimes (python.exe, .NET JIT) call timing APIs
    constantly — without dedup a hooked benign process floods both the
    console and the JSONL.  The first signal per key is emitted at once;
    repeats inside ``_EVASION_EMIT_INTERVAL`` are counted and folded into
    the next allowed emission's ``suppressed_count`` detail.
    """
    key = ((event.image or "").lower(), event.kind, event.api)
    now = event.timestamp.timestamp()
    last_emit, suppressed = _evasion_windows.get(key, (0.0, 0))
    if now - last_emit < _EVASION_EMIT_INTERVAL:
        _evasion_windows[key] = (last_emit, suppressed + 1)
        return False
    if suppressed:
        event.details["suppressed_count"] = suppressed
    _evasion_windows[key] = (now, 0)
    return True


def drain_frida(
    monitor: FridaInjectionMonitor,
    correlator: Correlator,
    writer: EventSink,
    auto_attach: bool = False,
    raw_events: bool = False,
    kill_on_beacon: bool = False,
) -> None:
    while True:
        try:
            runtime_event = monitor.events().get_nowait()
        except queue.Empty:
            return
        if raw_events:
            writer.write("frida_raw", runtime_event.payload)
        if runtime_event.event_type == "hook_ready":
            pid = runtime_event.payload.get("actor_pid", "?")
            net = runtime_event.payload.get("network_hooks", False)
            n_hooks = runtime_event.payload.get("hooked_exports", 0)
            ws2 = runtime_event.payload.get("ws2_32_loaded", False)
            wh = runtime_event.payload.get("winhttp_loaded", False)
            wi = runtime_event.payload.get("wininet_loaded", False)
            mods = []
            if ws2:
                mods.append("ws2_32")
            if wh:
                mods.append("winhttp")
            if wi:
                mods.append("wininet")
            print(
                f"[HOOKS] PID {pid}: {n_hooks} exports hooked, "
                f"network={'OK' if net else 'PENDING'}, "
                f"net modules: {', '.join(mods) or 'none'}",
                flush=True,
            )
            continue
        if runtime_event.event_type == "process_create":
            parent_pid = runtime_event.payload.get("parent_pid")
            try:
                actor_pid = int(parent_pid)
            except (TypeError, ValueError):
                actor_pid = None
            if actor_pid is not None and actor_pid > 0:
                correlator.note_process_create_hint(actor_pid, runtime_event.payload)
        evasion_event = runtime_event_to_evasion(runtime_event)
        if evasion_event is not None:
            if _evasion_emit_allowed(evasion_event):
                writer.write("evasion", evasion_event)
                suppressed = evasion_event.details.get("suppressed_count")
                suffix = f" (+{suppressed} repeats)" if suppressed else ""
                print(
                    f"[EVASION:{evasion_event.kind}] PID {evasion_event.pid or '-'} "
                    f"({evasion_event.image or 'unknown'}) via {evasion_event.api}{suffix}",
                    flush=True,
                )
            continue
        process_event = runtime_event_to_process(runtime_event)
        if process_event is not None:
            writer.write("frida_process", process_event)
            emit_signature_findings(get_signature_engine(), process_event, writer)
            correlator.add_process(process_event)
            if auto_attach and should_auto_attach(process_event):
                safe_attach(monitor, process_event.pid)
            continue
        network_event = runtime_event_to_network(runtime_event)
        if network_event is not None:
            signature_findings = emit_signature_findings(
                get_signature_engine(), network_event, writer
            )
            handle_network_event(
                network_event,
                correlator,
                writer,
                signature_findings=signature_findings,
                kill_on_beacon=kill_on_beacon,
            )
            continue
        primitive = runtime_event_to_primitive(runtime_event)
        if primitive is not None:
            feed_primitive(primitive, correlator, writer)


def feed_primitive(primitive: MemoryPrimitive, correlator: Correlator, writer: EventSink) -> None:
    """Log a primitive from any sensor and report the findings it completes."""
    writer.write("primitive", primitive)
    for finding in correlator.add_primitive(primitive):
        writer.write("finding", finding)
        print_finding(finding)
