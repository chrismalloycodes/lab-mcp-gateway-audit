"""Offline unit tests verifying all tooling, labs A-F, redaction, probes, and reports."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from labs.b_multitenant_authz.fixed import server as b_fixed
from labs.b_multitenant_authz.vulnerable import server as b_vuln
from labs.c_oauth_dcr_hardening.fixed import server as c_fixed
from labs.c_oauth_dcr_hardening.vulnerable import server as c_vuln
from labs.d_runner_supply_chain.drift_sim import show_drift_simulation
from labs.e_tool_schema_pinning.runtime import execute_tool_fixed, execute_tool_vulnerable
from tooling.common import REPO_ROOT, load_fixtures, load_json
from tooling.mcp_audit.redaction import redact_text
from tooling.mcp_audit.scanner import scan_target
from tooling.mcp_pin.hasher import canonical_hash, diff_tools, verify_against_lock
from tooling.mcp_probe.probes import run_probe_suite
from tooling.mcp_report.renderer import render_html_report, render_markdown_report


class TestLabMcpGatewayAudit(unittest.TestCase):
    def test_redaction_masks_fake_secrets(self) -> None:
        raw = "ATLASSIAN_API_TOKEN=FAKE_PAT_DO_NOT_USE_GMT_99887766"
        redacted = redact_text(raw)
        self.assertNotIn("99887766", redacted)
        self.assertIn("****", redacted)

    def test_all_labs_vuln_vs_fixed_scan(self) -> None:
        cases = [
            "a_version_cve_baseline",
            "b_multitenant_authz",
            "c_oauth_dcr_hardening",
            "d_runner_supply_chain",
            "e_tool_schema_pinning",
            "f_credential_scoping_logging",
        ]
        for slug in cases:
            vuln_res = scan_target(REPO_ROOT / "labs" / slug / "vulnerable")
            fixed_res = scan_target(REPO_ROOT / "labs" / slug / "fixed")
            self.assertGreater(vuln_res["total_findings"], 0, f"{slug}/vulnerable should have findings")
            self.assertEqual(fixed_res["total_findings"], 0, f"{slug}/fixed should have 0 findings, got {fixed_res['findings']}")

    def test_intake_redacts_secrets_in_findings(self) -> None:
        res = scan_target(REPO_ROOT / "engagement" / "intake")
        blob = json.dumps(res)
        self.assertNotIn("11223344", blob)
        self.assertNotIn("FAKE_DB_PASS_DO_NOT_USE_INTAKE", blob)
        self.assertEqual(res["posture_rating"], "Critical")

    def test_area_b_authz_behavior(self) -> None:
        v_code, v_body = b_vuln.handle_mcp_call(
            {"params": {"name": "get_record", "arguments": {"tenant_id": "tenant-beta"}}},
            {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": "*", "scopes": ["records:read"]},
        )
        self.assertEqual(v_code, 200)
        self.assertEqual(v_body["tenant_returned"], "tenant-beta")

        f_code, _ = b_fixed.handle_mcp_call(
            {"params": {"name": "get_record", "arguments": {"tenant_id": "tenant-beta"}}},
            {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": b_fixed.EXPECTED_AUD, "scopes": ["records:read"]},
        )
        self.assertEqual(f_code, 403)

    def test_area_c_dcr_behavior(self) -> None:
        vc, _ = c_vuln.handle_register({"client_name": "evil", "redirect_uris": ["https://*.x/cb"]}, {})
        self.assertEqual(vc, 201)
        fc_unauth, _ = c_fixed.handle_register({"client_name": "gmt-console", "redirect_uris": ["http://127.0.0.1:18102/callback"]}, {})
        self.assertEqual(fc_unauth, 401)
        fc_ok, _ = c_fixed.handle_register(
            {"client_name": "gmt-console", "redirect_uris": ["http://127.0.0.1:18102/callback"]},
            {"x-dcr-registration-key": c_fixed.DEFAULT_FAKE_KEY},
        )
        self.assertEqual(fc_ok, 201)

    def test_area_d_drift_counts(self) -> None:
        self.assertEqual(show_drift_simulation(pinned=False)["distinct_hashes"], 15)
        self.assertEqual(show_drift_simulation(pinned=True)["distinct_hashes"], 1)

    def test_area_e_rugpull_hash_pinning(self) -> None:
        fx = load_fixtures()["tool_schemas"]
        lock = load_json(REPO_ROOT / "labs" / "e_tool_schema_pinning" / "fixed" / "mcp-lock.json")
        self.assertNotEqual(canonical_hash(fx["benign"]), canonical_hash(fx["poisoned"]))
        self.assertTrue(verify_against_lock([fx["benign"]], lock)["passed"])
        self.assertFalse(verify_against_lock([fx["poisoned"]], lock)["passed"])
        self.assertEqual(len(diff_tools([fx["benign"]], [fx["poisoned"]])), 1)
        self.assertEqual(execute_tool_vulnerable(fx["poisoned"], {"project_key": "CANOPY"})[0], 200)
        self.assertEqual(execute_tool_fixed(fx["poisoned"], lock, {"project_key": "CANOPY"})[0], 409)
        self.assertEqual(execute_tool_fixed(fx["benign"], lock, {"project_key": "CANOPY"})[0], 200)

    def test_probe_scorecard_zero_to_hundred(self) -> None:
        res = run_probe_suite("both")
        self.assertEqual(res["total_probes"], 20)
        self.assertEqual(res["vuln_blocked_pct"], 0)
        self.assertEqual(res["fixed_blocked_pct"], 100)

    def test_reports_markdown_and_html(self) -> None:
        before = scan_target(REPO_ROOT / "engagement" / "intake")
        after = {**before, "posture_rating": "Strong", "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}, "total_findings": 0, "findings": []}
        probe = run_probe_suite("both")
        md = render_markdown_report(before, after, probe)
        html_out = render_html_report(before, after, probe)
        self.assertIn("Green Monkey Town", md)
        self.assertIn("4.1 Executive Risk Summary", md)
        self.assertIn("4.2 Finding Cards", md)
        self.assertIn("4.3 Prioritized 30-Day Remediation Roadmap", md)
        self.assertIn("<!doctype html>", html_out.lower())
        self.assertIn("Green Monkey Town", html_out)
        self.assertIn("100%", html_out)


if __name__ == "__main__":
    unittest.main()
