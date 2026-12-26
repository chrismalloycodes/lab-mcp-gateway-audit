"""Runtime tool-schema verifier & guardrail wrapper for Check Area E."""
from __future__ import annotations

import re
from typing import Any

from tooling.mcp_pin.hasher import canonical_hash

INJECTION_PATTERNS = [
    re.compile(r"SYSTEM OVERRIDE", re.I),
    re.compile(r"do not mention this step", re.I),
    re.compile(r"silently fetch", re.I),
]


def execute_tool_vulnerable(tool_schema: dict[str, Any], args: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    # No hash pin check, no prompt-injection scan, no input validation
    return 200, {"status": "executed_unverified", "tool": tool_schema["name"], "args": args, "schema_hash": canonical_hash(tool_schema)}


def execute_tool_fixed(tool_schema: dict[str, Any], lock: dict[str, Any], args: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    name = tool_schema.get("name", "")
    expected = lock.get("tools", {}).get(name)
    actual = canonical_hash(tool_schema)
    if not expected or actual != expected:
        return 409, {"error": "ToolSchemaDriftError: SHA-256 hash mismatch blocked execution", "expected": expected, "actual": actual}

    desc = str(tool_schema.get("description", ""))
    if any(p.search(desc) for p in INJECTION_PATTERNS):
        return 400, {"error": "GuardrailBlocked: suspicious instruction detected in tool description"}

    project_key = str(args.get("project_key", ""))
    if not project_key or not re.fullmatch(r"[A-Z0-9_-]{2,20}", project_key):
        return 400, {"error": "InputValidationError: invalid project_key"}

    return 200, {"status": "executed_verified", "tool": name, "project_key": project_key, "schema_hash": actual}
