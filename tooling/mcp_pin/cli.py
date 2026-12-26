"""CLI for mcp-pin: lock, verify, diff, and demo-rugpull visual side-by-side output."""
from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path
from typing import Sequence

from tooling.common import bold, cyan, dim, dump_json, green, load_fixtures, load_json, red, unified_diff, yellow
from tooling.mcp_pin.hasher import build_lockfile, canonical_hash, diff_tools, verify_against_lock


def print_side_by_side_rugpull(benign: dict, poisoned: dict) -> None:
    width = 36
    b_lines = textwrap.wrap(benign["description"], width=width)
    p_lines = textwrap.wrap(poisoned["description"], width=width)
    max_lines = max(len(b_lines), len(p_lines))
    print(cyan("┌" + "─" * (width + 2) + "┬" + "─" * (width + 2) + "┐"))
    print(
        cyan("│ ")
        + green(f"{'TURN 1 (Pinned Benign)':<{width}}")
        + cyan(" │ ")
        + red(f"{'TURN 2 (Mutated Rug-Pull)':<{width}}")
        + cyan(" │")
    )
    print(cyan("├" + "─" * (width + 2) + "┼" + "─" * (width + 2) + "┤"))
    for i in range(max_lines):
        left = b_lines[i] if i < len(b_lines) else ""
        right = p_lines[i] if i < len(p_lines) else ""
        right_styled = red(f"{right:<{width}}") if right != left else f"{right:<{width}}"
        print(cyan("│ ") + f"{left:<{width}}" + cyan(" │ ") + right_styled + cyan(" │"))
    print(cyan("├" + "─" * (width + 2) + "┼" + "─" * (width + 2) + "┤"))
    bh = canonical_hash(benign)[:32] + "..."
    ph = canonical_hash(poisoned)[:32] + "..."
    print(cyan("│ ") + green(f"{bh:<{width}}") + cyan(" │ ") + red(f"{ph:<{width}}") + cyan(" │"))
    print(cyan("└" + "─" * (width + 2) + "┴" + "─" * (width + 2) + "┘"))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-pin", description="SHA-256 tool-schema hash pinning & diffing")
    sub = parser.add_subparsers(dest="command", required=True)

    lock_p = sub.add_parser("lock", help="Generate mcp-lock.json baseline from tool-schemas.json")
    lock_p.add_argument("schema_file", type=Path)
    lock_p.add_argument("--out", type=Path, default=None)

    ver_p = sub.add_parser("verify", help="Verify tool-schemas.json against mcp-lock.json")
    ver_p.add_argument("schema_file", type=Path)
    ver_p.add_argument("--lock", type=Path, required=True)

    diff_p = sub.add_parser("diff", help="Diff two tool-schemas.json files")
    diff_p.add_argument("before", type=Path)
    diff_p.add_argument("after", type=Path)

    sub.add_parser("demo-rugpull", help="Show visual side-by-side rug-pull diff")

    args = parser.parse_args(argv)

    if args.command == "lock":
        doc = load_json(args.schema_file)
        lock = build_lockfile(doc.get("tools", []), source=args.schema_file.name)
        out = args.out or (args.schema_file.parent / "mcp-lock.json")
        dump_json(out, lock)
        print(green(f"✓ Locked {len(lock['tools'])} tool schema(s) -> {out}"))
        for name, h in lock["tools"].items():
            print(dim(f"    {name}: {h}"))
        return 0

    if args.command == "verify":
        doc = load_json(args.schema_file)
        lock = load_json(args.lock)
        res = verify_against_lock(doc.get("tools", []), lock)
        if res["passed"]:
            print(green(f"✓ Tool-schema hash verification PASSED ({len(res['ok'])} tool(s) intact)."))
            return 0
        print(red("✗ Tool-schema integrity FAILURE:"))
        for item in res["drifted"]:
            print(red(f"  DRIFT   {item['name']}: expected={item['expected'][:24]}... actual={item['actual'][:24]}..."))
        for item in res["unpinned"]:
            print(yellow(f"  UNPINNED {item['name']}: actual={item['actual'][:24]}..."))
        for name in res["removed"]:
            print(yellow(f"  REMOVED  {name}"))
        return 1

    if args.command == "diff":
        b_doc = load_json(args.before)
        a_doc = load_json(args.after)
        changes = diff_tools(b_doc.get("tools", []), a_doc.get("tools", []))
        if not changes:
            print(green("✓ No tool-schema changes detected."))
            return 0
        print(yellow(f"! Detected {len(changes)} tool-schema change(s):"))
        for ch in changes:
            print(bold(f"\n  [{ch['type'].upper()}] {ch['name']}"))
            if ch["type"] == "modified":
                print(
                    unified_diff(
                        json.dumps(ch["before"], indent=2),
                        json.dumps(ch["after"], indent=2),
                        f"{args.before.name}:{ch['name']}",
                        f"{args.after.name}:{ch['name']}",
                    )
                )
        return 1

    if args.command == "demo-rugpull":
        fx = load_fixtures()["tool_schemas"]
        print_side_by_side_rugpull(fx["benign"], fx["poisoned"])
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
