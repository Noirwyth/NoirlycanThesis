from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

from noirlycan_agent.sensors.frida_hook_catalog import hook_catalog


def _hook_apis(bucket: str) -> list[str]:
    return sorted({spec.export for spec in hook_catalog() if spec.bucket == bucket})


DEFAULT_ALLOC = _hook_apis("alloc")
DEFAULT_WRITE = _hook_apis("write")
DEFAULT_EXEC = _hook_apis("exec")

TECHNIQUE_CHOICES = [
    "Process Hollowing (no-unmap)",
    "Process Hollowing",
    "Process Ghosting",
    "Process Doppelganging",
    "PE Injection",
    "Shellcode Injection",
    "DLL Injection from Disk",
    "Reflective DLL Injection",
    "Manual Mapping",
    "APC Injection",
    "Early Bird",
    "Thread Execution Hijacking",
    "Threadless Inject",
    "IAT Hooking",
    "Hook Injection",
    "Fiber Injection",
    "Threadpool Injection",
    "PoolParty",
    "PROPagate",
    "Enum Callback",
    "Extra Window Memory",
    "Atom Injection",
    "Instrumentation Callback",
    "Local Self Inject",
    "Custom",
]

DEFAULT_SEVERITY_ROWS = [
    {"cond": "3/3 primitives + execution confirmed", "s": "CRITICAL"},
    {"cond": "2/3 primitives + section mapping/context hijack", "s": "HIGH"},
    {"cond": "2/3 primitives", "s": "MEDIUM"},
    {"cond": "single primitive / support context", "s": "LOW"},
]

DEFAULT_SCORE_WEIGHTS = [
    {"label": "write_execute_confirmed", "pts": 45},
    {"label": "two_of_three_staging", "pts": 35},
    {"label": "full_3_of_3_confirmed", "pts": 20},
    {"label": "cross_process", "pts": 15},
    {"label": "local_staging", "pts": 10},
    {"label": "section_mapping", "pts": 10},
    {"label": "executable_protection", "pts": 10},
    {"label": "suspended_spawn", "pts": 15},
    {"label": "related_file", "pts": 10},
    {"label": "pe_file", "pts": 5},
    {"label": "unsigned_file", "pts": 10},
    {"label": "high_entropy_file", "pts": 5},
    {"label": "dll_path_remote_thread", "pts": 5},
    {"label": "context_read_prep", "pts": 5},
]

# Named primitive sequences — chain name is shown on matched findings; tech is the technique label.
DEFAULT_CHAINS: list[dict[str, Any]] = [
    {
        "name": "Section-mapping loader",
        "tech": "Process Hollowing (no-unmap)",
        "steps": [
            {"op": "alloc", "api": "NtCreateSection"},
            {"op": "write", "api": "NtMapViewOfSection"},
            {"op": "exec", "api": "SetThreadContext"},
        ],
    },
    {
        "name": "Classic hollowing",
        "tech": "Process Hollowing",
        "steps": [
            {"op": "write", "api": "NtMapViewOfSection"},
            {"op": "exec", "api": "ResumeThread"},
        ],
    },
    {
        "name": "Shellcode remote-thread",
        "tech": "Shellcode Injection",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "CreateRemoteThread"},
        ],
    },
    {
        "name": "PE remote-thread",
        "tech": "PE Injection",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "CreateRemoteThread"},
        ],
    },
    {
        "name": "Nt shellcode thread",
        "tech": "Shellcode Injection",
        "steps": [
            {"op": "alloc", "api": "NtAllocateVirtualMemory"},
            {"op": "write", "api": "NtWriteVirtualMemory"},
            {"op": "exec", "api": "NtCreateThreadEx"},
        ],
    },
    {
        "name": "APC queue inject",
        "tech": "APC Injection",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "QueueUserAPC"},
        ],
    },
    {
        "name": "Early Bird APC",
        "tech": "Early Bird",
        "steps": [
            {"op": "alloc", "api": "NtAllocateVirtualMemory"},
            {"op": "write", "api": "NtWriteVirtualMemory"},
            {"op": "exec", "api": "QueueUserAPC"},
        ],
    },
    {
        "name": "DLL path inject",
        "tech": "DLL Injection from Disk",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "CreateRemoteThread"},
        ],
    },
    {
        "name": "Thread context hijack",
        "tech": "Thread Execution Hijacking",
        "steps": [
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "SetThreadContext"},
            {"op": "exec", "api": "ResumeThread"},
        ],
    },
    {
        "name": "Nt APC inject",
        "tech": "APC Injection",
        "steps": [
            {"op": "alloc", "api": "NtAllocateVirtualMemory"},
            {"op": "write", "api": "NtWriteVirtualMemory"},
            {"op": "exec", "api": "NtQueueApcThread"},
        ],
    },
    {
        "name": "Early Bird APC (NT)",
        "tech": "Early Bird",
        "steps": [
            {"op": "alloc", "api": "NtAllocateVirtualMemory"},
            {"op": "write", "api": "NtWriteVirtualMemory"},
            {"op": "exec", "api": "NtQueueApcThreadEx"},
        ],
    },
    {
        "name": "Reflective DLL map",
        "tech": "Reflective DLL Injection",
        "steps": [
            {"op": "alloc", "api": "NtAllocateVirtualMemory"},
            {"op": "write", "api": "NtWriteVirtualMemory"},
            {"op": "exec", "api": "RtlCreateUserThread"},
        ],
    },
    {
        "name": "Threadless protect-write",
        "tech": "Threadless Inject",
        "steps": [
            {"op": "alloc", "api": "VirtualProtectEx"},
            {"op": "write", "api": "WriteProcessMemory"},
        ],
    },
    {
        "name": "IAT pointer overwrite",
        "tech": "IAT Hooking",
        "steps": [
            {"op": "alloc", "api": "VirtualProtectEx"},
            {"op": "write", "api": "WriteProcessMemory"},
        ],
    },
    {
        "name": "Fiber execution",
        "tech": "Fiber Injection",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "SwitchToFiber"},
        ],
    },
    {
        "name": "Threadpool wait callback",
        "tech": "Threadpool Injection",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "SubmitThreadpoolWait"},
        ],
    },
    {
        "name": "PoolParty worker item",
        "tech": "PoolParty",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "TpPostWork"},
        ],
    },
    {
        "name": "PROPagate callback",
        "tech": "PROPagate",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "SetPropW"},
            {"op": "exec", "api": "SendNotifyMessageW"},
        ],
    },
    {
        "name": "EnumWindows callback",
        "tech": "Enum Callback",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "EnumWindows"},
        ],
    },
    {
        "name": "Extra window memory",
        "tech": "Extra Window Memory",
        "steps": [
            {"op": "write", "api": "SetWindowLongPtrW"},
            {"op": "exec", "api": "SendMessageW"},
        ],
    },
    {
        "name": "Atom execute stage",
        "tech": "Atom Injection",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "NtAddAtom"},
        ],
    },
    {
        "name": "Instrumentation callback",
        "tech": "Instrumentation Callback",
        "steps": [
            {"op": "alloc", "api": "VirtualAllocEx"},
            {"op": "write", "api": "WriteProcessMemory"},
            {"op": "exec", "api": "NtSetInformationProcess"},
        ],
    },
    {
        "name": "Local shellcode staging",
        "tech": "Local Self Inject",
        "steps": [
            {"op": "alloc", "api": "VirtualAlloc"},
            {"op": "write", "api": "memcpy"},
            {"op": "exec", "api": "CreateThread"},
        ],
    },
]


@dataclass
class Ruleset:
    alloc: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOC))
    write: list[str] = field(default_factory=lambda: list(DEFAULT_WRITE))
    exec: list[str] = field(default_factory=lambda: list(DEFAULT_EXEC))
    min_primitives: int = 2
    congruence: bool = True
    temporal: bool = True
    capture: int = 5
    net_watch: int = 5
    auto_attach: bool = True
    beacon: bool = True
    # Also flag LAN/private destinations as beacon candidates (lab C2 on the
    # same subnet). Allowlist entries still win — trim them to unleash it.
    beacon_private: bool = False
    folders: list[str] = field(default_factory=lambda: ["D:\\", "C:\\Users\\Public\\Downloads"])
    allowlist: list[str] = field(
        default_factory=lambda: ["10.0.0.0/8", "192.168.0.0/16", "127.0.0.1/32"]
    )
    sev: list[dict[str, str]] = field(default_factory=lambda: list(DEFAULT_SEVERITY_ROWS))
    chains: list[dict[str, Any]] = field(default_factory=lambda: list(DEFAULT_CHAINS))
    score: dict[str, Any] = field(
        default_factory=lambda: {
            "weights": list(DEFAULT_SCORE_WEIGHTS),
            "crit": 80,
            "high": 55,
            "med": 30,
        }
    )
    auto_kill: bool = False
    auto_kill_min_severity: str = "CRITICAL"
    # FP suppressions pushed to every agent's signature engine — match-dicts
    # like {rule: "c2-*", image: "regex"}; see postex_rules.yaml "suppress:".
    fp_suppressions: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["min_primitives"] = max(2, min(3, int(self.min_primitives)))
        return payload

    @classmethod
    def from_dict(cls, raw: object) -> Ruleset:
        if not isinstance(raw, dict):
            return cls()
        min_primitives = int(raw.get("min_primitives", 2))
        min_primitives = max(2, min(3, min_primitives))
        score_raw = raw.get("score") if isinstance(raw.get("score"), dict) else {}
        return cls(
            alloc=_str_list(raw.get("alloc"), DEFAULT_ALLOC),
            write=_str_list(raw.get("write"), DEFAULT_WRITE),
            exec=_str_list(raw.get("exec"), DEFAULT_EXEC),
            min_primitives=min_primitives,
            congruence=bool(raw.get("congruence", True)),
            temporal=bool(raw.get("temporal", True)),
            capture=max(1, min(8, int(raw.get("capture", 5)))),
            net_watch=max(1, min(15, int(raw.get("net_watch", 5)))),
            auto_attach=bool(raw.get("auto_attach", True)),
            beacon=bool(raw.get("beacon", True)),
            beacon_private=bool(raw.get("beacon_private", raw.get("include_private", False))),
            folders=_str_list(raw.get("folders"), ["D:\\", "C:\\Users\\Public\\Downloads"]),
            allowlist=_str_list(
                raw.get("allowlist"),
                ["10.0.0.0/8", "192.168.0.0/16", "127.0.0.1/32"],
            ),
            sev=_dict_list(raw.get("sev"), DEFAULT_SEVERITY_ROWS),
            chains=_dict_list(raw.get("chains"), DEFAULT_CHAINS),
            score={
                "weights": _dict_list(score_raw.get("weights"), DEFAULT_SCORE_WEIGHTS),
                "crit": int(score_raw.get("crit", 80)),
                "high": int(score_raw.get("high", 55)),
                "med": int(score_raw.get("med", 30)),
            },
            auto_kill=bool(raw.get("auto_kill", False)),
            auto_kill_min_severity=str(raw.get("auto_kill_min_severity") or "CRITICAL").upper(),
            fp_suppressions=_dict_list(raw.get("fp_suppressions"), []),
        )


def _str_list(value: object, fallback: list[str]) -> list[str]:
    if not isinstance(value, list):
        return list(fallback)
    return [str(item).strip() for item in value if str(item).strip()]


def _dict_list(value: object, fallback: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return list(fallback)
    rows: list[dict[str, Any]] = []
    for item in value:
        if isinstance(item, dict):
            rows.append(dict(item))
    return rows or list(fallback)


def ruleset_to_toml(ruleset: Ruleset, *, host: str, port: int, token: str) -> str:
    payload = ruleset.to_dict()
    lines = [
        "[server]",
        f'endpoint = "{host}:{port}"',
        f'token = "{token}"',
        "",
        "[capture]",
        f"window_minutes = {payload['capture']}",
        f"network_watch_minutes = {payload['net_watch']}",
        f"auto_attach = {'true' if payload['auto_attach'] else 'false'}",
        f"min_primitives = {payload['min_primitives']}",
        f"auto_kill = {'true' if payload['auto_kill'] else 'false'}",
        f'auto_kill_min_severity = "{payload["auto_kill_min_severity"]}"',
        "",
        "[watch]",
        "folders = [",
    ]
    for folder in payload["folders"]:
        lines.append(f'  "{folder}",')
    lines.extend(
        [
            "]",
            "",
            "[network]",
            f"flag_non_private = {'true' if payload['beacon'] else 'false'}",
            f"include_private = {'true' if payload['beacon_private'] else 'false'}",
            "allowlist = [",
        ]
    )
    for cidr in payload["allowlist"]:
        lines.append(f'  "{cidr}",')
    lines.append("]")
    return "\n".join(lines) + "\n"


def ruleset_json(ruleset: Ruleset) -> str:
    return json.dumps(ruleset.to_dict(), indent=2, ensure_ascii=False)
