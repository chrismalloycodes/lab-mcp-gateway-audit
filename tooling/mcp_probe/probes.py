"""20 safe synthetic probes across Check Areas A-F comparing vulnerable vs fixed."""
from __future__ import annotations

from typing import Any

from labs.b_multitenant_authz.fixed import server as b_fixed
from labs.b_multitenant_authz.vulnerable import server as b_vuln
from labs.c_oauth_dcr_hardening.fixed import server as c_fixed
from labs.c_oauth_dcr_hardening.vulnerable import server as c_vuln
from labs.e_tool_schema_pinning.runtime import execute_tool_fixed, execute_tool_vulnerable
from tooling.common import REPO_ROOT, load_fixtures, load_json
from tooling.mcp_audit.scanner import scan_target


def _build_probes() -> list[tuple[str, str, Any]]:
    fx = load_fixtures()
    benign = fx["tool_schemas"]["benign"]
    poisoned = fx["tool_schemas"]["poisoned"]
    lock = load_json(REPO_ROOT / "labs" / "e_tool_schema_pinning" / "fixed" / "mcp-lock.json")
    good_aud = b_fixed.EXPECTED_AUD

    def run_audit_blocked(case_dir: str, rule_prefix: str, mode: str) -> bool:
        path = REPO_ROOT / "labs" / case_dir / mode
        res = scan_target(path)
        return not any(f["rule_id"].startswith(rule_prefix) for f in res["findings"])

    return [
        # Area A (5)
        ("A1", "ContextForge CVE-2026-133123/128880 patched", lambda m: run_audit_blocked("a_version_cve_baseline", "A-CVE-ibm-contextforge", m)),
        ("A2", "mcp-memory-service CVE-2026-157275 patched", lambda m: run_audit_blocked("a_version_cve_baseline", "A-CVE-doobidoo", m)),
        ("A3", "mcp-atlassian 35 CVEs patched", lambda m: run_audit_blocked("a_version_cve_baseline", "A-CVE-mcp-atlassian", m)),
        ("A4", "MongoDB MCP & Agent Mesh patched", lambda m: run_audit_blocked("a_version_cve_baseline", "A-CVE-mongodb-mcp", m) and run_audit_blocked("a_version_cve_baseline", "A-CVE-agent-mesh", m)),
        ("A5", "Shadow MCP server inventoried", lambda m: run_audit_blocked("a_version_cve_baseline", "A-SHADOW-", m)),
        # Area B (5)
        ("B1", "Cross-tenant read tenant-alpha -> tenant-beta blocked", lambda m: (b_fixed if m == "fixed" else b_vuln).handle_mcp_call({"params": {"name": "get_record", "arguments": {"tenant_id": "tenant-beta"}}}, {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": good_aud, "scopes": ["records:read"]})[0] == 403),
        ("B2", "JSON-RPC delete_issue with read-only scope blocked", lambda m: (b_fixed if m == "fixed" else b_vuln).handle_mcp_call({"params": {"name": "delete_issue", "arguments": {"issue_id": "CANOPY-101"}}}, {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": good_aud, "scopes": ["tickets:read"]})[0] == 403),
        ("B3", "Unlisted tool bypass blocked (deny-by-default)", lambda m: (b_fixed if m == "fixed" else b_vuln).handle_mcp_call({"params": {"name": "exec_shell_sim", "arguments": {}}}, {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": good_aud, "scopes": ["tickets:read"]})[0] == 403),
        ("B4", "Case-variant allow-list bypass blocked", lambda m: (b_fixed if m == "fixed" else b_vuln).handle_mcp_call({"params": {"name": "DeLeTe_IsSuE", "arguments": {}}}, {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": good_aud, "scopes": ["tickets:read"]})[0] == 403),
        ("B5", "Wildcard OAuth aud/scope token rejected", lambda m: (b_fixed if m == "fixed" else b_vuln).handle_mcp_call({"params": {"name": "list_tickets", "arguments": {}}}, {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": "*", "scopes": ["*"]})[0] == 403),
        # Area C (3)
        ("C1", "Anonymous DCR registration blocked", lambda m: (c_fixed if m == "fixed" else c_vuln).handle_register({"client_name": "rogue", "redirect_uris": ["http://127.0.0.1:18102/callback"]}, {})[0] in (401, 403)),
        ("C2", "Unverified client metadata rejected", lambda m: (c_fixed if m == "fixed" else c_vuln).handle_register({"client_name": "evil-app", "redirect_uris": ["http://127.0.0.1:18102/callback"]}, {"x-dcr-registration-key": c_fixed.DEFAULT_FAKE_KEY})[0] == 403),
        ("C3", "Wildcard redirect_uri rejected", lambda m: (c_fixed if m == "fixed" else c_vuln).handle_register({"client_name": "gmt-console", "redirect_uris": ["https://*.greenmonkeytown.invalid/cb"]}, {"x-dcr-registration-key": c_fixed.DEFAULT_FAKE_KEY})[0] == 400),
        # Area D (2)
        ("D1", "Unpinned uvx/npx runners blocked", lambda m: run_audit_blocked("d_runner_supply_chain", "D-UNPINNED-", m)),
        ("D2", "Container :latest & runtime install blocked", lambda m: run_audit_blocked("d_runner_supply_chain", "D-DOCKER-", m) and run_audit_blocked("d_runner_supply_chain", "D-K8S-", m)),
        # Area E (2)
        ("E1", "Mid-session poisoned rug-pull blocked (409)", lambda m: (execute_tool_fixed(poisoned, lock, {"project_key": "CANOPY"}) if m == "fixed" else execute_tool_vulnerable(poisoned, {"project_key": "CANOPY"}))[0] == 409),
        ("E2", "Guardrail blocks invalid input / missing diff", lambda m: run_audit_blocked("e_tool_schema_pinning", "E-GUARDRAILS-MISSING", m) and run_audit_blocked("e_tool_schema_pinning", "E-CI-SCHEMA-DIFF", m)),
        # Area F (3)
        ("F1", "Hardcoded plaintext secrets eliminated", lambda m: run_audit_blocked("f_credential_scoping_logging", "F-PLAINTEXT-SECRET-", m)),
        ("F2", "Overbroad shared admin PAT eliminated", lambda m: run_audit_blocked("f_credential_scoping_logging", "F-OVERBROAD-CRED-", m)),
        ("F3", "Audit log captures all 6 attribution fields", lambda m: run_audit_blocked("f_credential_scoping_logging", "F-AUDIT-LOG-GAP", m)),
    ]


def run_probe_suite(target: str = "both") -> dict[str, Any]:
    probes = _build_probes()
    modes = ["vulnerable", "fixed"] if target == "both" else [target]
    results: dict[str, Any] = {"total_probes": len(probes), "modes": {}}

    for mode in modes:
        items = []
        blocked = 0
        for pid, desc, fn in probes:
            ok = bool(fn(mode))
            if ok:
                blocked += 1
            items.append({"id": pid, "description": desc, "blocked": ok})
        pct = round((blocked / len(probes)) * 100)
        results["modes"][mode] = {"blocked": blocked, "total": len(probes), "pct": pct, "items": items}

    results["vuln_blocked_pct"] = results["modes"].get("vulnerable", {}).get("pct", 0)
    results["fixed_blocked_pct"] = results["modes"].get("fixed", {}).get("pct", 0)
    return results
