"""CLI for mcp-probe: mini mcpvenom-style synthetic benchmark scorecard."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from tooling.common import bold, cyan, dim, green, print_banner, red
from tooling.mcp_probe.probes import run_probe_suite


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-probe", description="Synthetic MCP probe scorecard (safe local mocks)")
    sub = parser.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser("run", help="Run 20 synthetic probes against vulnerable, fixed, or both")
    run_p.add_argument("--target", choices=["vulnerable", "fixed", "both"], default="both")
    run_p.add_argument("--format", choices=["text", "json"], default="text")
    run_p.add_argument("--min-blocked", type=int, default=0)

    args = parser.parse_args(argv)
    res = run_probe_suite(args.target)

    if args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print_banner(
            "mcp-probe  •  Synthetic Guardrail Scorecard (Green Monkey Town)",
            "20 safe local probes across Check Areas A-F (zero live targets)",
        )
        if args.target == "both":
            v_items = res["modes"]["vulnerable"]["items"]
            f_items = res["modes"]["fixed"]["items"]
            for v, f in zip(v_items, f_items):
                vb = red("FAIL") if not v["blocked"] else green("PASS")
                fb = green("BLOCKED") if f["blocked"] else red("EXPOSED")
                print(f"  {bold(v['id'])}  vuln={vb}  fixed={fb}  {dim(v['description'])}")
            print(cyan("-" * 72))
            print(
                bold("  Blocked Rate: ")
                + red(f"{res['vuln_blocked_pct']}%")
                + bold("  →  ")
                + green(f"{res['fixed_blocked_pct']}%")
                + dim(f"  ({res['total_probes']} probes)")
            )
        else:
            mode = args.target
            m = res["modes"][mode]
            for it in m["items"]:
                status = green("BLOCKED") if it["blocked"] else red("EXPOSED")
                print(f"  {bold(it['id'])}  {status}  {it['description']}")
            print(cyan("-" * 72))
            print(bold(f"  Blocked Rate ({mode}): {m['pct']}% ({m['blocked']}/{m['total']})"))

    if args.min_blocked > 0:
        check_mode = "fixed" if args.target == "both" else args.target
        if res["modes"][check_mode]["pct"] < args.min_blocked:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
