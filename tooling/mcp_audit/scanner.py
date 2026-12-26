"""Core read-only scanner orchestrating Check Areas A-F."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tooling.common import ORG_NAME, SEVERITY_ORDER
from tooling.mcp_audit.redaction import redact_text
from tooling.mcp_audit.rules.area_a_cves import check_area_a
from tooling.mcp_audit.rules.area_b_authz import check_area_b
from tooling.mcp_audit.rules.area_c_dcr import check_area_c
from tooling.mcp_audit.rules.area_d_runners import check_area_d
from tooling.mcp_audit.rules.area_e_schemas import check_area_e
from tooling.mcp_audit.rules.area_f_creds import check_area_f


def scan_target(target: Path, organization: str = ORG_NAME) -> dict[str, Any]:
    target = target.resolve()
    raw_findings: list[dict[str, Any]] = []
    for checker in (
        check_area_a,
        check_area_b,
        check_area_c,
        check_area_d,
        check_area_e,
        check_area_f,
    ):
        raw_findings.extend(checker(target))

    # Sort deterministically by severity desc, area asc, rule_id asc
    raw_findings.sort(
        key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["area"], f["rule_id"])
    )

    findings: list[dict[str, Any]] = []
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for idx, f in enumerate(raw_findings, 1):
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        findings.append({
            "id": f"MCP-{idx:03d}",
            "rule_id": f["rule_id"],
            "title": redact_text(f["title"]),
            "severity": sev,
            "area": f["area"],
            "evidence": redact_text(f["evidence"]),
            "impact": redact_text(f["impact"]),
            "recommended_fix": redact_text(f["recommended_fix"]),
            "effort": f["effort"],
            "status": "OPEN",
        })

    if counts["Critical"] > 0:
        posture = "Critical"
    elif counts["High"] > 0:
        posture = "High"
    elif counts["Medium"] > 0:
        posture = "Moderate"
    else:
        posture = "Strong"

    mcp_configs = len(list(target.rglob("mcp.json")))
    inventories = len(list(target.rglob("version-inventory.json")))
    manifests = (
        len(list(target.rglob("Dockerfile*")))
        + len(list(target.rglob("*.yaml")))
        + len(list(target.rglob("*.yml")))
        + len(list(target.rglob("*.tf")))
    )

    return {
        "schema_version": "1.0",
        "organization": organization,
        "target": str(target),
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "posture_rating": posture,
        "scope": {
            "mcp_configs": mcp_configs,
            "inventories": inventories,
            "runner_manifests": manifests,
            "mode": "read-only (zero production proxy changes)",
        },
        "counts": counts,
        "total_findings": len(findings),
        "findings": findings,
    }
