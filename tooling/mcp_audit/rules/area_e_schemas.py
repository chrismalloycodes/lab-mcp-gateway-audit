"""Area E: Tool-Schema Integrity & Poisoning / Rug-Pull Defense rules."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def canonical_tool_hash(tool: dict[str, Any]) -> str:
    canonical = json.dumps(tool, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def check_area_e(target: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    schema_files = list(target.rglob("tool-schemas.json"))
    lock_files = list(target.rglob("mcp-lock.json"))
    locks_by_dir: dict[Path, dict[str, Any]] = {}
    for lf in lock_files:
        try:
            locks_by_dir[lf.parent] = json.loads(lf.read_text(encoding="utf-8"))
        except Exception:
            continue

    for sf in schema_files:
        try:
            doc = json.loads(sf.read_text(encoding="utf-8"))
        except Exception:
            continue
        rel = sf.relative_to(target)
        tools = doc.get("tools", [])
        lock = locks_by_dir.get(sf.parent)

        if not lock:
            findings.append({
                "rule_id": "E-HASH-PIN-MISSING",
                "title": "Missing SHA-256 tool-description hash pin baseline (mcp-lock.json)",
                "severity": "High",
                "area": "E",
                "evidence": f"{rel}: {len(tools)} tool(s) loaded dynamically with no mcp-lock.json",
                "impact": "Upstream servers can silently poison tool descriptions mid-session (rug-pull attack).",
                "recommended_fix": "Generate baseline hashes via `mcp-pin lock` and block execution on SHA-256 mismatch.",
                "effort": "Quick Win (<1 day)",
            })
        else:
            pinned = lock.get("tools", {})
            for tool in tools:
                name = tool.get("name", "unknown")
                actual = canonical_tool_hash(tool)
                expected = pinned.get(name)
                if not expected:
                    findings.append({
                        "rule_id": f"E-TOOL-UNPINNED-{name}",
                        "title": f"Unpinned tool schema '{name}' missing from mcp-lock.json",
                        "severity": "High",
                        "area": "E",
                        "evidence": f"{rel}: {name} actual={actual[:22]}... (not in baseline)",
                        "impact": "Newly introduced or unreviewed tools bypass schema integrity verification.",
                        "recommended_fix": "Review tool definition via `mcp-pin diff` and record baseline hash before deployment.",
                        "effort": "Quick Win (<1 day)",
                    })
                elif expected != actual:
                    findings.append({
                        "rule_id": f"E-TOOL-DRIFT-{name}",
                        "title": f"Tool-description SHA-256 mismatch detected for '{name}' (rug-pull)",
                        "severity": "High",
                        "area": "E",
                        "evidence": f"{rel}: expected={expected[:22]}..., actual={actual[:22]}...",
                        "impact": "Tool description or parameters mutated after approval; potential hidden prompt-injection / exfiltration payload.",
                        "recommended_fix": "Block tool execution immediately, inspect changes with `mcp-pin diff`, and roll back upstream server.",
                        "effort": "Quick Win (<1 day)",
                    })

        if not doc.get("ci_schema_diff_enabled", False):
            findings.append({
                "rule_id": "E-CI-SCHEMA-DIFF",
                "title": "Automated CI/CD tool-schema diffing disabled",
                "severity": "Medium",
                "area": "E",
                "evidence": f"{rel}: ci_schema_diff_enabled=false",
                "impact": "Unreviewed upstream schema changes flow directly to production agents.",
                "recommended_fix": "Run `mcp-pin diff` on pull requests and fail CI on unapproved description/instruction edits.",
                "effort": "Quick Win (<1 day)",
            })

        guardrails = doc.get("guardrails", {})
        if not guardrails.get("input_validation", False) or not guardrails.get("prompt_injection_scan", False):
            findings.append({
                "rule_id": "E-GUARDRAILS-MISSING",
                "title": "Missing baseline tool-call defensive guardrails (mcpvenom exposure)",
                "severity": "High",
                "area": "E",
                "evidence": f"{rel}: input_validation={guardrails.get('input_validation', False)}, prompt_injection_scan={guardrails.get('prompt_injection_scan', False)}",
                "impact": "Zero built-in defenses between untrusted tool descriptions/content and executable calls (Dynatrace mcpvenom 22.9% baseline exploitability).",
                "recommended_fix": "Enable strict input/output schema validation and suspicious instruction blocking before tool execution.",
                "effort": "Small (1-3 days)",
            })

    return findings
