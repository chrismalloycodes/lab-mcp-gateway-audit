"""CLI for mcp-report: Markdown by default, optional --format html."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from tooling.common import REPO_ROOT, green, load_json
from tooling.mcp_audit.scanner import scan_target
from tooling.mcp_probe.probes import run_probe_suite
from tooling.mcp_report.renderer import render_html_report, render_markdown_report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-report", description="Generate Section 4 Executive Reports (Markdown default, optional HTML)")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate report from baseline (and optional after) scan JSON")
    gen.add_argument("--before", type=Path, required=True)
    gen.add_argument("--after", type=Path, default=None)
    gen.add_argument("--format", choices=["md", "html"], default="md")
    gen.add_argument("--with-probes", action="store_true")
    gen.add_argument("--output", type=Path, default=None)

    demo = sub.add_parser("demo", help="Generate Green Monkey Town sample report from engagement/intake")
    demo.add_argument("--format", choices=["md", "html"], default="md")
    demo.add_argument("--output", type=Path, default=None)

    args = parser.parse_args(argv)

    if args.command == "generate":
        before = load_json(args.before)
        after = load_json(args.after) if args.after else None
        probe_summary = run_probe_suite("both") if args.with_probes else None
        fmt = args.format
        content = render_html_report(before, after, probe_summary) if fmt == "html" else render_markdown_report(before, after, probe_summary)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(content, encoding="utf-8")
            print(green(f"✓ Wrote {fmt.upper()} Executive Report -> {args.output}"))
        else:
            print(content, end="")
        return 0

    if args.command == "demo":
        intake = REPO_ROOT / "engagement" / "intake"
        before = scan_target(intake, organization="Green Monkey Town")
        after = {
            **before,
            "posture_rating": "Strong",
            "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            "total_findings": 0,
            "findings": [],
        }
        probe_summary = run_probe_suite("both")
        fmt = args.format
        ext = "html" if fmt == "html" else "md"
        out = args.output or (REPO_ROOT / "engagement" / "deliverables" / f"sample-executive-report.{ext}")
        content = render_html_report(before, after, probe_summary) if fmt == "html" else render_markdown_report(before, after, probe_summary)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")
        print(green(f"✓ Generated Green Monkey Town {fmt.upper()} Executive Report -> {out}"))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
