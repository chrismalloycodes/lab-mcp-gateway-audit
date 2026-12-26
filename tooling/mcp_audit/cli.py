"""CLI entrypoint for read-only mcp-audit diagnostic scanner."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from tooling.common import (
    SEVERITY_ORDER,
    bold,
    cyan,
    dim,
    dump_json,
    green,
    red,
    severity_badge,
)
from tooling.mcp_audit.scanner import scan_target


def render_markdown(result: dict) -> str:
    c = result["counts"]
    lines = [
        f"# MCP Audit Scan — {result['organization']}",
        "",
        f"- **Posture Rating:** **{result['posture_rating']}**",
        f"- **Findings:** {c['Critical']} Critical · {c['High']} High · {c['Medium']} Medium · {c['Low']} Low",
        f"- **Target:** `{result['target']}`",
        f"- **Mode:** {result['scope']['mode']}",
        "",
    ]
    if not result["findings"]:
        lines.append("All inspected controls passed with **0 findings**.")
        return "\n".join(lines) + "\n"
    for f in result["findings"]:
        lines.extend([
            f"### {f['id']}: {f['title']}",
            f"- **Severity & Check Area:** {f['severity']} · Area {f['area']}",
            f"- **Evidence:** `{f['evidence']}`",
            f"- **Impact:** {f['impact']}",
            f"- **Recommended Fix:** {f['recommended_fix']}",
            f"- **Effort Estimate:** {f['effort']}",
            "",
        ])
    return "\n".join(lines)


def render_terminal(result: dict) -> None:
    c = result["counts"]
    print(bold(f"mcp-audit scan  •  {result['organization']}  •  Posture: {result['posture_rating']}"))
    print(
        dim(
            f"  target={result['target']}  |  "
            f"configs={result['scope']['mcp_configs']} manifests={result['scope']['runner_manifests']}"
        )
    )
    print(
        f"  Findings: {red(str(c['Critical']) + ' Critical')} · "
        f"{c['High']} High · {c['Medium']} Medium · {c['Low']} Low"
    )
    print()
    if not result["findings"]:
        print(green("  ✓ CLEAN: 0 findings detected across Check Areas A-F."))
        return
    for f in result["findings"]:
        badge = severity_badge(f["severity"])
        print(f"  {badge} {bold(f['id'])} [Area {f['area']}] {f['title']}")
        print(dim(f"           evidence: {f['evidence']}"))
        print(dim(f"           fix:      {f['recommended_fix']}"))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-audit", description="Read-only MCP Gateway & Tool-Hash Audit CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    scan_p = sub.add_parser("scan", help="Scan a directory of MCP configs, inventories, and manifests")
    scan_p.add_argument("target", type=Path, help="Path to inspect (read-only)")
    scan_p.add_argument("--format", choices=["text", "json", "md"], default="text")
    scan_p.add_argument("--output", type=Path, default=None, help="Optional file path to write output")
    scan_p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="none")
    scan_p.add_argument("--org", default="Green Monkey Town")

    args = parser.parse_args(argv)
    if args.command == "scan":
        result = scan_target(args.target, organization=args.org)
        if args.format == "json":
            rendered = json.dumps(result, indent=2) + "\n"
            if args.output:
                dump_json(args.output, result)
            else:
                print(rendered, end="")
        elif args.format == "md":
            rendered = render_markdown(result)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(rendered, encoding="utf-8")
            else:
                print(rendered, end="")
        else:
            render_terminal(result)
            if args.output:
                dump_json(args.output, result)
                print(cyan(f"\n  Saved JSON report -> {args.output}"))

        if args.fail_on != "none":
            threshold = SEVERITY_ORDER[args.fail_on.capitalize()]
            if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in result["findings"]):
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
