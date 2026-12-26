"""CLI for mcp-remediate."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from tooling.common import REPO_ROOT, WORKSPACE_ROOT, bold
from tooling.mcp_remediate.patchers import sync_remediation

CASE_MAP = {
    "a": "a_version_cve_baseline",
    "b": "b_multitenant_authz",
    "c": "c_oauth_dcr_hardening",
    "d": "d_runner_supply_chain",
    "e": "e_tool_schema_pinning",
    "f": "f_credential_scoping_logging",
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-remediate", description="Apply deterministic remediations with diff preview")
    sub = parser.add_subparsers(dest="command", required=True)
    app_p = sub.add_parser("apply", help="Apply remediation for a lab case into .workspace/<case>")
    app_p.add_argument("--case", choices=sorted(CASE_MAP), required=True)
    app_p.add_argument("--dry-run", action="store_true")
    app_p.add_argument("--write", action="store_true", help="Write changes (default unless --dry-run)")

    args = parser.parse_args(argv)
    if args.command == "apply":
        slug = CASE_MAP[args.case]
        lab_dir = REPO_ROOT / "labs" / slug
        ws_dir = WORKSPACE_ROOT / args.case
        print(bold(f"mcp-remediate apply  •  Case {args.case.upper()} ({slug})"))
        sync_remediation(lab_dir / "vulnerable", lab_dir / "fixed", ws_dir, dry_run=args.dry_run)
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
