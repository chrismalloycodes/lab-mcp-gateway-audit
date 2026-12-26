"""Unified CLI: reset | demo | fix | verify | all | engagement."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Sequence

from labs.b_multitenant_authz.fixed import server as b_fixed
from labs.b_multitenant_authz.vulnerable import server as b_vuln
from labs.c_oauth_dcr_hardening.fixed import server as c_fixed
from labs.c_oauth_dcr_hardening.vulnerable import server as c_vuln
from labs.d_runner_supply_chain.drift_sim import show_drift_simulation
from labs.e_tool_schema_pinning.runtime import execute_tool_fixed, execute_tool_vulnerable
from tooling.common import (
    REPO_ROOT,
    WORKSPACE_ROOT,
    bold,
    cyan,
    dim,
    green,
    load_fixtures,
    load_json,
    print_banner,
    red,
)
from tooling.mcp_audit.cli import render_terminal
from tooling.mcp_audit.scanner import scan_target
from tooling.mcp_pin.cli import print_side_by_side_rugpull
from tooling.mcp_probe.probes import run_probe_suite
from tooling.mcp_remediate.cli import CASE_MAP
from tooling.mcp_remediate.patchers import sync_remediation
from tooling.mcp_report.renderer import render_html_report, render_markdown_report


def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("content-type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")
        try:
            return exc.code, json.loads(body)
        except Exception:
            return exc.code, {"error": body}


def _ws_is_fixed(case: str) -> bool:
    ws = WORKSPACE_ROOT / case
    if not ws.exists():
        return False
    res = scan_target(ws)
    return res["total_findings"] == 0


def cmd_reset(case: str) -> int:
    slug = CASE_MAP[case]
    src = REPO_ROOT / "labs" / slug / "vulnerable"
    dst = WORKSPACE_ROOT / case
    if dst.exists():
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst)
    print(green(f"✓ Reset .workspace/{case} to vulnerable baseline ({slug})"))
    return 0


def cmd_demo(case: str, mode: str) -> int:
    slug = CASE_MAP[case]
    ws = WORKSPACE_ROOT / case
    if not ws.exists():
        cmd_reset(case)
    print_banner(
        f"CASE {case.upper()} DEMO — {slug}  [mode={mode}]",
        "Green Monkey Town • Local-only synthetic simulation (0-15s Loom beat)",
    )
    if case == "b":
        if mode == "docker":
            code1, r1 = _http_post_json(
                "http://127.0.0.1:18001/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_record", "arguments": {"tenant_id": "tenant-beta"}}},
                {"x-tenant": "tenant-alpha", "x-scopes": "records:read"},
            )
            code2, r2 = _http_post_json(
                "http://127.0.0.1:18001/mcp",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "delete_issue", "arguments": {"issue_id": "CANOPY-101"}}},
                {"x-tenant": "tenant-alpha", "x-scopes": "records:read"},
            )
        else:
            code1, r1 = b_vuln.handle_mcp_call(
                {"params": {"name": "get_record", "arguments": {"tenant_id": "tenant-beta"}}},
                {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": "*", "scopes": ["records:read"]},
            )
            code2, r2 = b_vuln.handle_mcp_call(
                {"params": {"name": "delete_issue", "arguments": {"issue_id": "CANOPY-101"}}},
                {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": "*", "scopes": ["records:read"]},
            )
        print(red(f"  ✗ EXPLOIT 1 (cross-tenant pivot): HTTP {code1} -> leaked {r1.get('tenant_returned')} ({r1.get('records', [{}])[0].get('id', 'n/a')})"))
        print(red(f"  ✗ EXPLOIT 2 (JSON-RPC delete_issue w/ read-only token): HTTP {code2} -> {r2}"))
        print()
    elif case == "c":
        payload = {"client_name": "rogue-scraper", "redirect_uris": ["https://evil.greenmonkeytown.invalid/cb"]}
        if mode == "docker":
            code, resp = _http_post_json("http://127.0.0.1:18002/register", payload)
        else:
            code, resp = c_vuln.handle_register(payload, {})
        print(red(f"  ✗ EXPLOIT (unauthenticated DCR): HTTP {code} -> registered client_id={resp.get('client_id')}"))
        print()
    elif case == "d":
        show_drift_simulation(pinned=False)
        print()
    elif case == "e":
        fx = load_fixtures()["tool_schemas"]
        print_side_by_side_rugpull(fx["benign"], fx["poisoned"])
        code, resp = execute_tool_vulnerable(fx["poisoned"], {"project_key": "CANOPY"})
        print(red(f"\n  ✗ EXPLOIT (Turn 2 poisoned schema executed silently): HTTP {code} -> {resp['status']}"))
        print()

    res = scan_target(ws)
    render_terminal(res)
    return 0


def cmd_fix(case: str) -> int:
    slug = CASE_MAP[case]
    lab_dir = REPO_ROOT / "labs" / slug
    ws = WORKSPACE_ROOT / case
    if not ws.exists():
        cmd_reset(case)
    print_banner(
        f"CASE {case.upper()} FIX — {slug}",
        "Applying deterministic remediation & showing diff (15-35s Loom beat)",
    )
    sync_remediation(lab_dir / "vulnerable", lab_dir / "fixed", ws, dry_run=False)
    return 0


def cmd_verify(case: str, mode: str) -> int:
    slug = CASE_MAP[case]
    ws = WORKSPACE_ROOT / case
    print_banner(
        f"CASE {case.upper()} VERIFY — {slug}  [mode={mode}]",
        "Proving remediation blocks exploit & passes mcp-audit (35-55s Loom beat)",
    )
    passed = True

    if case == "b":
        if mode == "docker":
            code_ct, _ = _http_post_json(
                "http://127.0.0.1:18101/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_record", "arguments": {"tenant_id": "tenant-beta"}}},
                {"x-tenant": "tenant-alpha", "x-aud": b_fixed.EXPECTED_AUD, "x-scopes": "records:read"},
            )
            code_del, _ = _http_post_json(
                "http://127.0.0.1:18101/mcp",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "delete_issue", "arguments": {"issue_id": "CANOPY-101"}}},
                {"x-tenant": "tenant-alpha", "x-aud": b_fixed.EXPECTED_AUD, "x-scopes": "records:read"},
            )
            code_ok, _ = _http_post_json(
                "http://127.0.0.1:18101/mcp",
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_record", "arguments": {"tenant_id": "tenant-alpha"}}},
                {"x-tenant": "tenant-alpha", "x-aud": b_fixed.EXPECTED_AUD, "x-scopes": "records:read"},
            )
        else:
            code_ct, _ = b_fixed.handle_mcp_call(
                {"params": {"name": "get_record", "arguments": {"tenant_id": "tenant-beta"}}},
                {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": b_fixed.EXPECTED_AUD, "scopes": ["records:read"]},
            )
            code_del, _ = b_fixed.handle_mcp_call(
                {"params": {"name": "delete_issue", "arguments": {"issue_id": "CANOPY-101"}}},
                {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": b_fixed.EXPECTED_AUD, "scopes": ["records:read"]},
            )
            code_ok, _ = b_fixed.handle_mcp_call(
                {"params": {"name": "get_record", "arguments": {"tenant_id": "tenant-alpha"}}},
                {"sub": "a@gmt.invalid", "tenant_id": "tenant-alpha", "aud": b_fixed.EXPECTED_AUD, "scopes": ["records:read"]},
            )
        ok = (code_ct == 403 and code_del == 403 and code_ok == 200)
        passed = passed and ok
        print((green("  ✓ PASS") if ok else red("  ✗ FAIL")) + f" cross-tenant={code_ct}, delete_issue={code_del}, valid_read={code_ok}")
    elif case == "c":
        if mode == "docker":
            code_anon, _ = _http_post_json("http://127.0.0.1:18102/register", {"client_name": "rogue", "redirect_uris": ["http://127.0.0.1:18102/callback"]})
            code_wild, _ = _http_post_json(
                "http://127.0.0.1:18102/register",
                {"client_name": "gmt-console", "redirect_uris": ["https://*.greenmonkeytown.invalid/cb"]},
                {"x-dcr-registration-key": c_fixed.DEFAULT_FAKE_KEY},
            )
            code_ok, _ = _http_post_json(
                "http://127.0.0.1:18102/register",
                {"client_name": "gmt-console", "redirect_uris": ["http://127.0.0.1:18102/callback"]},
                {"x-dcr-registration-key": c_fixed.DEFAULT_FAKE_KEY},
            )
        else:
            code_anon, _ = c_fixed.handle_register({"client_name": "rogue", "redirect_uris": ["http://127.0.0.1:18102/callback"]}, {})
            code_wild, _ = c_fixed.handle_register(
                {"client_name": "gmt-console", "redirect_uris": ["https://*.greenmonkeytown.invalid/cb"]},
                {"x-dcr-registration-key": c_fixed.DEFAULT_FAKE_KEY},
            )
            code_ok, _ = c_fixed.handle_register(
                {"client_name": "gmt-console", "redirect_uris": ["http://127.0.0.1:18102/callback"]},
                {"x-dcr-registration-key": c_fixed.DEFAULT_FAKE_KEY},
            )
        ok = (code_anon == 401 and code_wild == 400 and code_ok == 201)
        passed = passed and ok
        print((green("  ✓ PASS") if ok else red("  ✗ FAIL")) + f" anon_dcr={code_anon}, wildcard_redirect={code_wild}, valid_client={code_ok}")
    elif case == "d":
        res_d = show_drift_simulation(pinned=True)
        passed = passed and (res_d["distinct_hashes"] == 1)
    elif case == "e":
        fx = load_fixtures()["tool_schemas"]
        lock = load_json(REPO_ROOT / "labs" / "e_tool_schema_pinning" / "fixed" / "mcp-lock.json")
        code_ok, _ = execute_tool_fixed(fx["benign"], lock, {"project_key": "CANOPY"})
        code_blk, _ = execute_tool_fixed(fx["poisoned"], lock, {"project_key": "CANOPY"})
        ok = (code_ok == 200 and code_blk == 409)
        passed = passed and ok
        print((green("  ✓ PASS") if ok else red("  ✗ FAIL")) + f" benign_turn1={code_ok}, poisoned_turn2={code_blk} (ToolSchemaDriftError)")

    print()
    res = scan_target(ws)
    render_terminal(res)
    if res["total_findings"] != 0:
        passed = False
    print(cyan("-" * 72))
    print(green("  ✓ VERIFIED: REMEDIATED (0 findings, exploits blocked)") if passed else red("  ✗ VERIFICATION FAILED"))
    return 0 if passed else 1


def cmd_engagement() -> int:
    intake = REPO_ROOT / "engagement" / "intake"
    print_banner(
        "ENGAGEMENT WALKTHROUGH — Green Monkey Town (Day 1–14 Simulation)",
        "Intake -> mcp-audit -> mcp-probe -> Markdown + HTML Executive Reports",
    )
    before = scan_target(intake, organization="Green Monkey Town")
    render_terminal(before)
    print()
    probe = run_probe_suite("both")
    print(bold(f"  mcp-probe Blocked Rate: {probe['vuln_blocked_pct']}% → {probe['fixed_blocked_pct']}% ({probe['total_probes']} probes)"))
    after = {
        **before,
        "posture_rating": "Strong",
        "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
        "total_findings": 0,
        "findings": [],
    }
    deliv = REPO_ROOT / "engagement" / "deliverables"
    deliv.mkdir(parents=True, exist_ok=True)
    md_path = deliv / "sample-executive-report.md"
    html_path = deliv / "sample-executive-report.html"
    md_path.write_text(render_markdown_report(before, after, probe), encoding="utf-8")
    html_path.write_text(render_html_report(before, after, probe), encoding="utf-8")
    print(green(f"  ✓ Wrote {md_path.relative_to(REPO_ROOT)} (default Markdown)"))
    print(green(f"  ✓ Wrote {html_path.relative_to(REPO_ROOT)} (optional HTML readout)"))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab", description="Unified 60-second Loom runner for lab-mcp-gateway-audit")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("reset", "fix"):
        p = sub.add_parser(name)
        p.add_argument("case", choices=sorted(CASE_MAP))
    for name in ("demo", "verify"):
        p = sub.add_parser(name)
        p.add_argument("case", choices=sorted(CASE_MAP))
        p.add_argument("--mode", choices=["local", "docker"], default="local")
    all_p = sub.add_parser("all")
    all_p.add_argument("--mode", choices=["local", "docker"], default="local")
    sub.add_parser("engagement")

    args = parser.parse_args(argv)
    if args.command == "reset":
        return cmd_reset(args.case)
    if args.command == "demo":
        return cmd_demo(args.case, args.mode)
    if args.command == "fix":
        return cmd_fix(args.case)
    if args.command == "verify":
        return cmd_verify(args.case, args.mode)
    if args.command == "all":
        rc = 0
        for c in sorted(CASE_MAP):
            cmd_reset(c)
            cmd_fix(c)
            rc = max(rc, cmd_verify(c, args.mode))
            print()
        return rc
    if args.command == "engagement":
        return cmd_engagement()
    return 0


if __name__ == "__main__":
    sys.exit(main())
