r"""Signature engine for post-exploitation telemetry.

Injection primitives are correlated by :class:`~.correlator.Correlator`;
post-exploitation techniques (credential access, lateral movement, Kerberos
abuse, persistence, staging/OPSEC infra) instead match *single events* —
a command line, a registry write, a named pipe, an LSASS handle.

Rules live in ``rules/postex_rules.yaml`` so the catalog is editable from the
dashboard / by hand without touching code.  Each rule declares which event
channels it applies to (``sources``) plus AND-combined field matchers::

    - id: cred-lsass-access
      name: LSASS handle with VM read
      phase: credential_access
      mitre: T1003.001
      severity: high
      score: 80
      match:
        sources: [sysmon]
        event_ids: [10]
        target_image: lsass\.exe$
        granted_access_vm_read: true

Supported matcher keys (all optional; every key that is present must match):

* ``sources``       — event channel: ``sysmon``, ``process``, ``file``, ``network``
* ``event_ids``     — Sysmon/Security event ids (ints)
* ``kinds``         — ``TelemetryEvent.kind`` prefixes (``sysmon_eid_10`` ...)
* ``image``         — regex on event image / creator image
* ``parent_image``  — regex on parent image (process events)
* ``cmdline``       — regex on command line
* ``target_image``  — regex on ``TargetImage`` (EID 10) or similar fields
* ``target_object`` — regex on ``TargetObject`` (registry EID 12-14)
* ``pipe_name``     — regex on ``PipeName`` (EID 17/18)
* ``filename``      — regex on ``TargetFilename`` / ``FileEvent.path``
* ``dest_port``     — destination port list (network events)
* ``dest_port_list``— alias of ``dest_port``
* ``granted_access_vm_read`` — EID 10 GrantedAccess contains PROCESS_VM_READ
* ``fields``        — dict of ``{detail_key: regex}`` escape hatch

A match produces a :class:`~.models.Finding` so signature hits flow through
the same JSONL/dashboard path as correlated injection findings.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path
from typing import Any, Iterable

from noirlycan_core.models import (
    FileEvent,
    Finding,
    NetworkConnectionEvent,
    ProcessAccessEvent,
    ProcessEvent,
    Severity,
    TelemetryEvent,
)
from noirlycan_core.storage.log_store import find_project_root

try:
    import yaml
except ImportError:  # pragma: no cover - declared as a hard dependency
    yaml = None

_PROCESS_VM_READ = 0x0010

_SEVERITY_ORDER = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class PostexRule:
    """One signature rule from ``postex_rules.yaml``."""

    id: str
    name: str
    phase: str
    score: int
    severity: str
    mitre: str
    description: str
    match: dict[str, Any] = field(default_factory=dict)
    # When true the agent is allowed to terminate the *actor* of this finding
    # outright (auto-kill still gated by the console policy severity gate).
    auto_kill: bool = False


def _rules_yaml_path() -> Path | None:
    """Locate ``postex_rules.yaml``: project-root ``rules/`` override first,
    then the copy packaged inside ``noirlycan_core``."""
    override = (find_project_root() / "rules" / "postex_rules.yaml").resolve()
    if override.is_file():
        return override
    try:
        resource = files("noirlycan_core").joinpath("rules/postex_rules.yaml")
    except (ModuleNotFoundError, TypeError):
        return None
    return Path(str(resource)) if resource.is_file() else None


def _load_yaml_document() -> dict[str, Any]:
    """Raw YAML mapping for the rules file — ``{}`` on missing/invalid files."""
    path = _rules_yaml_path()
    if path is None or yaml is None:
        return {}
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(document, dict):
        return {}
    return document


def load_postex_suppressions() -> list[dict[str, Any]]:
    """FP suppressions from ``postex_rules.yaml`` ``suppress:`` section.

    Each entry is a match-dict applied to the event context; an optional
    ``rule`` glob limits which signature rules it silences.
    """
    document = _load_yaml_document()
    raw = document.get("suppress")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def load_postex_rules() -> list[PostexRule]:
    """Parse ``postex_rules.yaml``; missing/invalid file -> empty engine."""
    document = _load_yaml_document()
    raw_rules = document.get("rules")
    if not isinstance(raw_rules, list):
        return []
    rules: list[PostexRule] = []
    for raw in raw_rules:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        rules.append(
            PostexRule(
                id=str(raw["id"]),
                name=str(raw.get("name") or raw["id"]),
                phase=str(raw.get("phase") or "post_exploit"),
                score=max(0, min(100, int(raw.get("score", 50)))),
                severity=str(raw.get("severity") or "medium").lower(),
                mitre=str(raw.get("mitre") or ""),
                description=str(raw.get("description") or ""),
                match=raw.get("match") if isinstance(raw.get("match"), dict) else {},
                auto_kill=bool(raw.get("auto_kill", False)),
            )
        )
    return rules


def _search(pattern: str, value: object) -> bool:
    if value is None:
        return False
    try:
        return re.search(pattern, str(value), re.IGNORECASE) is not None
    except re.error:
        return False


def _detail(details: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = details.get(key)
        if value is not None and str(value) != "":
            return str(value)
    return None


def _event_context(event: object) -> dict[str, Any] | None:
    """Normalize any event type into a flat match context."""
    if isinstance(event, ProcessEvent):
        return {
            "source": "process",
            "event_id": event.event_id,
            "kind": "process_create",
            "image": event.image,
            "parent_image": event.parent_image,
            "cmdline": event.command_line,
            "integrity": event.integrity_level,
            "details": {},
        }
    if isinstance(event, FileEvent):
        return {
            "source": "file",
            "event_id": event.event_id,
            "kind": "file_create",
            "image": event.creator_image,
            "parent_image": None,
            "cmdline": None,
            "filename": event.path,
            "details": {"TargetFilename": event.path},
        }
    if isinstance(event, NetworkConnectionEvent):
        return {
            "source": "network",
            "event_id": event.event_id,
            "kind": "sysmon_eid_3",
            "image": event.image,
            "parent_image": None,
            "cmdline": None,
            "dest_port": event.destination_port,
            "details": {"DestinationHostname": event.destination_hostname},
        }
    if isinstance(event, ProcessAccessEvent):
        return {
            "source": "sysmon",
            "event_id": 10,
            "kind": "sysmon_eid_10",
            "image": None,
            "parent_image": None,
            "cmdline": None,
            "details": {
                "SourceProcessId": str(event.actor_pid),
                "TargetProcessId": str(event.target_pid),
                "GrantedAccess": hex(event.granted_access),
                "CallTrace": event.call_trace,
            },
        }
    if isinstance(event, TelemetryEvent):
        details = dict(event.data or {})
        event_id = details.get("EventId") or details.get("EventID")
        return {
            "source": str(getattr(event.source, "value", event.source)),
            "event_id": event.event_id or _safe_int(event_id) or _eid_from_kind(event.kind),
            "kind": event.kind,
            "image": _detail(details, "Image", "SourceImage", "process_image")
            or event.process_image,
            "parent_image": _detail(details, "ParentImage", "parent_image"),
            "cmdline": _detail(details, "CommandLine", "command_line"),
            "integrity": _detail(details, "IntegrityLevel", "integrity_level"),
            "details": details,
        }
    return None


def _eid_from_kind(kind: str) -> int | None:
    match = re.search(r"eid_(\d+)$", str(kind))
    return int(match.group(1)) if match else None


def _safe_int(value: object) -> int | None:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _granted_access_has_vm_read(details: dict[str, Any]) -> bool:
    access = _safe_int(details.get("GrantedAccess"))
    return access is not None and bool(access & _PROCESS_VM_READ)


def _rule_matches(rule: PostexRule, ctx: dict[str, Any]) -> bool:
    spec = rule.match
    sources = spec.get("sources")
    if sources:
        wanted = {str(s) for s in sources}
        effective = {ctx["source"]}
        # Live-parsed Sysmon events (EID 1 -> ProcessEvent, EID 3 ->
        # NetworkConnectionEvent, EID 11 -> FileEvent) carry a specialised
        # source label, but they ARE sysmon-sourced — rules scoped to
        # ``sources: [sysmon]`` must still match them.  Frida-captured
        # ProcessEvents get the same eligibility (same cmdline semantics).
        if ctx["source"] in {"process", "network", "file"}:
            effective.add("sysmon")
        if not effective & wanted:
            return False
    # ``event_ids`` is strict: a rule scoped to specific Sysmon ids must not
    # fire on id-less events (Frida ProcessEvents etc.).  Parsed Sysmon
    # events now carry their real id via ``models.*.event_id``.
    if spec.get("event_ids") and ctx["event_id"] not in {
        _safe_int(item) for item in spec["event_ids"]
    }:
        return False
    kinds = spec.get("kinds")
    if kinds and not any(str(ctx["kind"]).startswith(str(k)) for k in kinds):
        return False

    regex_fields = (
        ("image", ctx["image"]),
        ("parent_image", ctx["parent_image"]),
        ("cmdline", ctx["cmdline"]),
        ("integrity", ctx.get("integrity")),
        ("filename", ctx.get("filename")),
        ("dest_host", (ctx["details"].get("DestinationHostname"))),
        (
            "target_image",
            _detail(ctx["details"], "TargetImage", "target_image"),
        ),
        (
            "target_object",
            _detail(ctx["details"], "TargetObject", "target_object"),
        ),
        ("pipe_name", _detail(ctx["details"], "PipeName", "pipe_name")),
        (
            "target_filename",
            _detail(ctx["details"], "TargetFilename", "target_filename"),
        ),
    )
    for key, value in regex_fields:
        pattern = spec.get(key)
        if pattern and not _search(str(pattern), value):
            return False

    # Negative matchers — ``image_not`` etc. drop the event when the actor
    # matches a known-benign pattern (e.g. Defender routinely opens LSASS
    # with VM_READ, so cred-lsass-access excludes MsMpEng).
    for key, value in regex_fields:
        pattern = spec.get(f"{key}_not")
        if pattern and _search(str(pattern), value):
            return False

    ports = spec.get("dest_port") or spec.get("dest_port_list")
    if ports:
        wanted = {_safe_int(item) for item in ports}
        if ctx.get("dest_port") not in wanted:
            return False

    if spec.get("granted_access_vm_read") and not _granted_access_has_vm_read(
        ctx["details"]
    ):
        return False

    for key, pattern in (spec.get("fields") or {}).items():
        if not _search(str(pattern), ctx["details"].get(key)):
            return False
    return True


# Fields an FP suppression may match on — same ctx keys as rule matching.
_SUPPRESS_FIELDS = (
    "image",
    "parent_image",
    "cmdline",
    "integrity",
    "filename",
    "dest_host",
    "target_image",
    "target_object",
    "target_filename",
    "pipe_name",
)

_SUPPRESS_CTX = {
    "image": lambda c: c["image"],
    "parent_image": lambda c: c["parent_image"],
    "cmdline": lambda c: c["cmdline"],
    "integrity": lambda c: c.get("integrity"),
    "filename": lambda c: c.get("filename"),
    "dest_host": lambda c: c["details"].get("DestinationHostname")
    or c["details"].get("DestinationIp"),
    "target_image": lambda c: _detail(c["details"], "TargetImage", "target_image"),
    "target_object": lambda c: _detail(c["details"], "TargetObject", "target_object"),
    "target_filename": lambda c: _detail(c["details"], "TargetFilename", "target_filename"),
    "pipe_name": lambda c: _detail(c["details"], "PipeName", "pipe_name"),
}


def _is_suppressed(
    rule_id: str, ctx: dict[str, Any], suppressions: list[dict[str, Any]]
) -> bool:
    for entry in suppressions:
        glob = entry.get("rule")
        if glob and not fnmatch.fnmatch(rule_id, str(glob)):
            continue
        fields = {k: v for k, v in entry.items() if k in _SUPPRESS_FIELDS}
        if not fields:
            continue
        if all(_search(str(pattern), _SUPPRESS_CTX[key](ctx)) for key, pattern in fields.items()):
            return True
    return False


class SignatureEngine:
    """Match post-exploitation signature rules against telemetry events.

    Repeated hits on the same (rule, actor, target) are deduplicated: a rule
    emits at most one finding per ``dedup_seconds`` window and folds the
    suppressed repeat count into the next finding's evidence.
    """

    def __init__(
        self,
        rules: Iterable[PostexRule] | None = None,
        dedup_seconds: float = 300.0,
    ) -> None:
        self.rules = list(rules) if rules is not None else load_postex_rules()
        self.dedup_seconds = dedup_seconds
        self.hits: dict[str, int] = {}
        # yaml ``suppress:`` entries are the baseline; console pushes merge
        # on top via set_suppressions (ruleset fp_suppressions + baseline).
        self.base_suppressions: list[dict[str, Any]] = load_postex_suppressions()
        self.suppressions: list[dict[str, Any]] = list(self.base_suppressions)
        self._emitted: dict[tuple[str, str, str], tuple[float, int]] = {}

    def set_suppressions(self, suppressions: Iterable[dict[str, Any]]) -> None:
        """Console-pushed FP suppressions (ruleset ``fp_suppressions``)."""
        self.suppressions = list(suppressions)

    def match(self, event: object) -> list[Finding]:
        ctx = _event_context(event)
        if ctx is None:
            return []
        timestamp = getattr(event, "timestamp", None)
        now = timestamp.timestamp() if timestamp else 0.0
        findings: list[Finding] = []
        for rule in self.rules:
            if not _rule_matches(rule, ctx):
                continue
            if _is_suppressed(rule.id, ctx, self.suppressions):
                continue
            self.hits[rule.id] = self.hits.get(rule.id, 0) + 1
            key = (
                rule.id,
                str(ctx["image"] or ""),
                str(_detail(ctx["details"], "TargetImage", "TargetObject") or ""),
            )
            last, repeats = self._emitted.get(key, (-1e30, 0))
            if now - last < self.dedup_seconds:
                self._emitted[key] = (last, repeats + 1)
                continue
            self._emitted[key] = (now, 0)
            finding = self._finding_for(rule, ctx, event)
            if repeats:
                finding.evidence["repeat_count_since_last"] = repeats
            findings.append(finding)
        return findings

    def _finding_for(
        self, rule: PostexRule, ctx: dict[str, Any], event: object
    ) -> Finding:
        timestamp = getattr(event, "timestamp", None) or datetime.now(timezone.utc)
        details = ctx["details"]
        pid = getattr(event, "pid", None) or _safe_int(
            details.get("SourceProcessId")
            or details.get("ProcessId")
            or details.get("ProcessID")
        )
        target_image = _detail(details, "TargetImage", "TargetObject")
        evidence = {
            "source": "signature",
            "signature_rule": rule.id,
            "phase": rule.phase,
            "event_source": ctx["source"],
            "event_kind": ctx["kind"],
            # Forensic surface: the raw fields the analyst actually wants on
            # the card — access mask, call trace, images, accounts.
            "event_fields": {
                key: str(value)[:400]
                for key, value in details.items()
                if value not in (None, "")
            },
        }
        if rule.auto_kill:
            evidence["auto_kill"] = True
        if ctx.get("cmdline"):
            evidence["command_line"] = str(ctx["cmdline"])[:400]
        if details.get("CallTrace"):
            evidence["call_trace"] = str(details["CallTrace"])[:400]
        if target_image:
            evidence["target_image"] = target_image

        # Description: rule text + the one-line "who did what to whom".
        summary_bits = []
        if ctx["image"]:
            summary_bits.append(str(ctx["image"]))
        if target_image:
            summary_bits.append(f"-> {target_image}")
        if details.get("GrantedAccess"):
            summary_bits.append(f"GrantedAccess {details['GrantedAccess']}")
        if ctx.get("cmdline"):
            summary_bits.append(f'cmd: {str(ctx["cmdline"])[:120]}')
        description = rule.description or rule.name
        if summary_bits:
            description = f"{description} — {' '.join(summary_bits)}"

        return Finding(
            timestamp=timestamp,
            severity=_severity(rule.severity),
            title=f"[{rule.phase.upper()}] {rule.name}",
            description=description,
            actor_pid=pid or 0,
            # Signature findings never point at a victim PID: the watch is
            # armed on the *source* pid and auto-kill must not mistake an
            # EID-10 target (e.g. lsass.exe) for the injected process.
            target_pid=None,
            primitives=(),
            actor_image=ctx["image"],
            target_image=target_image,
            score=rule.score,
            evidence=evidence,
            technique=rule.mitre or rule.id,
            technique_confidence="high",
        )


def _severity(name: str) -> Severity:
    try:
        return Severity(name if name in _SEVERITY_ORDER else "medium")
    except ValueError:
        return Severity.MEDIUM


def match_event(engine: SignatureEngine | None, event: object) -> list[Finding]:
    """Convenience helper used by the collector loop."""
    if engine is None:
        return []
    return engine.match(event)
