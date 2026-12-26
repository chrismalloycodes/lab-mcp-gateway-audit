"""Area B: Multi-Tenant & Cross-Tenant AuthZ Isolation rules."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def check_area_b(target: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    for p in list(target.rglob("gateway-policy.json")) + list(target.rglob("authz-policy.json")):
        try:
            pol = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        rel = p.relative_to(target)

        if not pol.get("enforce_tenant_claim_per_call", True):
            findings.append({
                "rule_id": "B-TENANT-ISOLATION",
                "title": "Shared broker session allows cross-tenant pivot",
                "severity": "Critical",
                "area": "B",
                "evidence": f"{rel}: enforce_tenant_claim_per_call=false",
                "impact": "An ordinary team account can pivot across tenant boundaries in A2A/MCP tool calls.",
                "recommended_fix": "Bind every A2A and MCP tool call to the verified caller tenant_id claim and reject mismatches with 403.",
                "effort": "Sprint (1-2 weeks)",
            })

        if pol.get("inspect_jsonrpc_tool_name") is False or pol.get("mode") == "http_path_only":
            findings.append({
                "rule_id": "B-JSONRPC-TOOL-AUTHZ",
                "title": "Gateway enforces HTTP path only (missing JSON-RPC tool-level authz)",
                "severity": "High",
                "area": "B",
                "evidence": f"{rel}: inspect_jsonrpc_tool_name={pol.get('inspect_jsonrpc_tool_name')}, mode={pol.get('mode')}",
                "impact": "Read-only callers authorized for POST /mcp can invoke privileged tools such as delete_issue inside the JSON-RPC body.",
                "recommended_fix": "Parse JSON-RPC method/params.name and enforce per-tool OAuth 2.1 scopes server-side.",
                "effort": "Small (1-3 days)",
            })

        allowlist_mode = pol.get("allowlist_enforcement", "server_deny_by_default")
        if allowlist_mode != "server_deny_by_default":
            findings.append({
                "rule_id": "B-ALLOWLIST-BYPASS",
                "title": "Client-only or bypassable tool allow-list (Agent Mesh bypass pattern)",
                "severity": "High",
                "area": "B",
                "evidence": f"{rel}: allowlist_enforcement={allowlist_mode}",
                "impact": "Case-variants, aliases, or missing server checks let callers circumvent tool allow-lists (CVE-2026-158227 pattern).",
                "recommended_fix": "Canonicalize tool names and enforce strict deny-by-default allow-lists server-side.",
                "effort": "Small (1-3 days)",
            })

        allowed_aud = pol.get("accepted_audiences", [])
        if "*" in allowed_aud or pol.get("allow_wildcard_scopes", False):
            findings.append({
                "rule_id": "B-OAUTH-AUD-SCOPE",
                "title": "Overbroad OAuth 2.1 audience or wildcard scope accepted",
                "severity": "High",
                "area": "B",
                "evidence": f"{rel}: accepted_audiences={allowed_aud}, allow_wildcard_scopes={pol.get('allow_wildcard_scopes', False)}",
                "impact": "Tokens minted for one MCP server can be replayed across unrelated tool servers.",
                "recommended_fix": "Validate exact aud matching target MCP server and enforce narrow per-tool scopes.",
                "effort": "Small (1-3 days)",
            })

    # Inspect nginx/envoy-like HTTP-only gateway configs in engagement/intake/gateway-routing
    for conf in target.rglob("*.conf"):
        text = conf.read_text(encoding="utf-8", errors="ignore")
        active_lines = "\n".join(
            line for line in text.splitlines() if not line.strip().startswith("#")
        )
        if "/mcp" in active_lines and "jsonrpc" not in active_lines.lower() and "params.name" not in active_lines.lower():
            rel = conf.relative_to(target)
            findings.append({
                "rule_id": "B-GW-PATH-ONLY-CONF",
                "title": "Reverse-proxy rule inspects HTTP /mcp path without JSON-RPC policy",
                "severity": "High",
                "area": "B",
                "evidence": f"{rel}: location /mcp routes without JSON-RPC tool-name inspection",
                "impact": "API gateway cannot distinguish safe read tools from destructive write tools on the same POST /mcp endpoint.",
                "recommended_fix": "Delegate JSON-RPC tool authorization to a tool-aware policy middleware or MCP broker.",
                "effort": "Small (1-3 days)",
            })
    return findings
