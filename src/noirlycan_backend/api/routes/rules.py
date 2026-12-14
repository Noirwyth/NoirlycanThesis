from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from noirlycan_agent.sensors.frida_hook_catalog import hook_catalog
from noirlycan_backend.api.auth import require_permission
from noirlycan_backend.api.deps import get_database, get_logs_dir
from noirlycan_backend.domain.ruleset import Ruleset, ruleset_to_toml
from noirlycan_core.classification.config import (
    classifier_rules_payload,
    load_classifier_config,
)
from noirlycan_core.detection.signatures import (
    load_postex_rules,
    load_postex_suppressions,
)
from noirlycan_core.runtime.agent_policy import load_agent_policy

router = APIRouter(prefix="/rules", tags=["rules"])


class RulesetBody(BaseModel):
    rules: dict[str, Any] = Field(default_factory=dict)


def _effective_correlation_rules(ruleset: Ruleset, logs_dir) -> dict[str, Any]:
    """Return ruleset fields aligned with the active correlator policy on disk."""
    payload = ruleset.to_dict()
    policy = load_agent_policy(logs_dir)
    if policy is not None:
        payload["min_primitives"] = policy.min_primitives
        payload["congruence"] = policy.congruence
        payload["temporal"] = policy.temporal
        return payload
    config = load_classifier_config(logs_dir)
    payload["min_primitives"] = config.minimum_operational_kinds
    return payload


@router.get("")
def get_rules(user: dict[str, Any] = Depends(require_permission("rules"))) -> dict[str, Any]:
    database = get_database()
    logs_dir = get_logs_dir()
    ruleset = database.load_ruleset()
    return {
        "rules": _effective_correlation_rules(ruleset, logs_dir),
        "saved": True,
        "version": database.active_ruleset_version(),
    }


@router.get("/catalog")
def get_rule_catalog(user: dict[str, Any] = Depends(require_permission("rules"))) -> dict[str, Any]:
    """Read-only rule coverage catalog shown below the editable correlation ruleset."""
    logs_dir = get_logs_dir()
    hooks = {"alloc": [], "write": [], "exec": [], "support": []}
    for spec in hook_catalog():
        key = spec.bucket or "support"
        hooks[key].append(spec.export)
    for key, values in hooks.items():
        hooks[key] = sorted(set(values))

    postex_rules = [asdict(rule) for rule in load_postex_rules()]
    return {
        "hooks": hooks,
        "postex_rules": postex_rules,
        "postex_suppressions": load_postex_suppressions(),
        "classifier": classifier_rules_payload(logs_dir),
        "counts": {
            "primitive_hooks": sum(len(hooks[key]) for key in ("alloc", "write", "exec")),
            "support_hooks": len(hooks["support"]),
            "postex_rules": len(postex_rules),
            "classifier_rules": len(classifier_rules_payload(logs_dir).get("rules") or []),
        },
    }


@router.put("")
def save_rules(
    body: RulesetBody,
    user: dict[str, Any] = Depends(require_permission("rules")),
) -> dict[str, Any]:
    database = get_database()
    logs_dir = get_logs_dir()
    ruleset = Ruleset.from_dict(body.rules)
    database.save_ruleset(ruleset)
    return {
        "ok": True,
        "rules": _effective_correlation_rules(ruleset, logs_dir),
        "saved": True,
        "version": database.active_ruleset_version(),
    }


@router.post("/reset")
def reset_rules(user: dict[str, Any] = Depends(require_permission("rules"))) -> dict[str, Any]:
    database = get_database()
    logs_dir = get_logs_dir()
    ruleset = Ruleset()
    database.save_ruleset(ruleset)
    return {
        "ok": True,
        "rules": _effective_correlation_rules(ruleset, logs_dir),
        "saved": True,
        "version": database.active_ruleset_version(),
    }


@router.get("/export.toml")
def export_toml(user: dict[str, Any] = Depends(require_permission("rules"))) -> PlainTextResponse:
    database = get_database()
    ruleset = database.load_ruleset()
    server = database.load_server_config()
    content = ruleset_to_toml(
        ruleset,
        host=str(server["host"]),
        port=int(server["port"]),
        token=str(server["token"]),
    )
    return PlainTextResponse(content, media_type="text/plain")
