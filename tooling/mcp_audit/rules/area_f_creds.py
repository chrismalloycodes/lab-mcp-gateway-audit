"""Area F: Credential Scoping, Secret Isolation & Audit Logging rules."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tooling.mcp_audit.redaction import looks_like_plaintext_secret, redact_text

REQUIRED_LOG_FIELDS = {"caller_id", "tenant_id", "tool_name", "schema_hash", "timestamp", "decision"}


def _walk_for_secrets(obj: Any, path_prefix: str, hits: list[tuple[str, str]]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _walk_for_secrets(v, f"{path_prefix}.{k}" if path_prefix else k, hits)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_for_secrets(item, f"{path_prefix}[{idx}]", hits)
    elif isinstance(obj, str) and looks_like_plaintext_secret(obj):
        hits.append((path_prefix, redact_text(obj)))


def check_area_f(target: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    # 1. Plaintext secrets inside mcp.json or manifest JSON files
    for cfg_path in list(target.rglob("mcp.json")) + list(target.rglob("credentials-config.json")):
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        rel = cfg_path.relative_to(target)
        hits: list[tuple[str, str]] = []
        _walk_for_secrets(data, "", hits)
        for field_path, redacted_val in hits:
            findings.append({
                "rule_id": f"F-PLAINTEXT-SECRET-{field_path.replace('.', '-')}",
                "title": f"Hardcoded credential detected in {rel.name}",
                "severity": "Critical",
                "area": "F",
                "evidence": f"{rel}: {field_path}={redacted_val}",
                "impact": "Plaintext API keys, PATs, or DB passwords in configs expose upstream systems via repo leaks and agent context.",
                "recommended_fix": "Rotate the credential and inject it at runtime via secret manager / env reference (${env:VAR_NAME}).",
                "effort": "Quick Win (<1 day)",
            })

    # 2. Overly broad upstream credential scoping
    for up_path in target.rglob("upstream-credentials.json"):
        try:
            data = json.loads(up_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        rel = up_path.relative_to(target)
        for cred in data.get("credentials", []):
            scopes = cred.get("scopes", [])
            shared = cred.get("shared_across_tools", False)
            ttl = cred.get("ttl_minutes", 0)
            if shared or any(s in ("*", "admin", "write:all", "root") for s in scopes) or ttl == 0 or ttl > 60:
                findings.append({
                    "rule_id": f"F-OVERBROAD-CRED-{cred.get('name', 'unknown')}",
                    "title": f"Overly broad upstream token '{cred.get('name', 'unknown')}'",
                    "severity": "Critical",
                    "area": "F",
                    "evidence": f"{rel}: scopes={scopes}, shared_across_tools={shared}, ttl_minutes={ttl}",
                    "impact": "Shared long-lived admin/PAT credentials expand any compromised MCP tool into full upstream write/admin access.",
                    "recommended_fix": "Split into per-tool, read-only where possible, short-lived (<=60m), tenant-scoped credentials.",
                    "effort": "Small (1-3 days)",
                })

    # 3. Audit logging schema completeness
    for log_path in target.rglob("logging-schema-sample.json"):
        try:
            sample = json.loads(log_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        rel = log_path.relative_to(target)
        event = sample.get("sample_event", sample)
        present = set(event.keys())
        missing = sorted(REQUIRED_LOG_FIELDS - present)
        if missing:
            findings.append({
                "rule_id": "F-AUDIT-LOG-GAP",
                "title": "Audit log schema missing attribution fields",
                "severity": "Medium",
                "area": "F",
                "evidence": f"{rel}: missing fields={missing}",
                "impact": "Missing caller/tenant/schema-hash attribution blocks forensic investigation and incident response.",
                "recommended_fix": "Emit structured JSON audit logs containing caller_id, tenant_id, tool_name, schema_hash, timestamp, and decision.",
                "effort": "Small (1-3 days)",
            })

    return findings
