"""Area C: OAuth Dynamic Client Registration (DCR) Hardening rules."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def check_area_c(target: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for p in list(target.rglob("iam-oauth-broker.json")) + list(target.rglob("dcr-config.json")):
        try:
            cfg = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        rel = p.relative_to(target)
        dcr_enabled = cfg.get("dcr_enabled", True)
        key_val = str(cfg.get("MCP_DCR_REGISTRATION_KEY", "") or "").strip()

        if dcr_enabled and not key_val:
            findings.append({
                "rule_id": "C-DCR-KEY-UNSET",
                "title": "MCP_DCR_REGISTRATION_KEY unset with DCR enabled",
                "severity": "Critical",
                "area": "C",
                "evidence": f"{rel}: dcr_enabled=true, MCP_DCR_REGISTRATION_KEY=<unset>",
                "impact": "Any unauthenticated caller can register rogue OAuth clients (CVE-2026-157275 / GHSA-5p27-64mv-pr73 pattern).",
                "recommended_fix": "Set MCP_DCR_REGISTRATION_KEY via secret manager (env ref) and rotate regularly, or disable DCR entirely.",
                "effort": "Quick Win (<1 day)",
            })

        exposure = cfg.get("dcr_endpoint_exposure", "internal")
        if dcr_enabled and exposure in ("public", "internet", "vpc-open"):
            findings.append({
                "rule_id": "C-DCR-OPEN-EXPOSURE",
                "title": "Open OAuth DCR endpoint reachable beyond trusted internal callers",
                "severity": "Critical",
                "area": "C",
                "evidence": f"{rel}: dcr_endpoint_exposure={exposure}",
                "impact": "Internet- or VPC-wide access permits arbitrary client creation and token harvesting.",
                "recommended_fix": "Restrict /register to internal network allow-list and authenticated pre-approved callers, or set dcr_enabled=false.",
                "effort": "Quick Win (<1 day)",
            })

        redirects = cfg.get("allowed_redirect_uris", [])
        has_wildcard = any("*" in str(u) for u in redirects)
        if has_wildcard or cfg.get("allow_unverified_metadata", False):
            findings.append({
                "rule_id": "C-DCR-REDIRECT-WILDCARD",
                "title": "Wildcard redirect URI or unverified dynamic client metadata allowed",
                "severity": "High",
                "area": "C",
                "evidence": f"{rel}: allowed_redirect_uris={redirects}, allow_unverified_metadata={cfg.get('allow_unverified_metadata', False)}",
                "impact": "Attackers can hijack authorization codes via subdomain/path redirect mismatches.",
                "recommended_fix": "Require exact allow-listed redirect URIs and pre-registered client metadata.",
                "effort": "Quick Win (<1 day)",
            })
    return findings
