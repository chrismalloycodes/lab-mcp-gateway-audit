"""Shared helpers for offline CLIs, ANSI styling, and fixture loading."""
from __future__ import annotations

import difflib
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = REPO_ROOT / ".workspace"
DATA_DIR = REPO_ROOT / "data"
ORG_NAME = "Green Monkey Town"

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty() or os.environ.get("FORCE_COLOR") == "1"


def style(text: str, code: str) -> str:
    if not use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def bold(text: str) -> str:
    return style(text, "1")


def red(text: str) -> str:
    return style(text, "1;31")


def green(text: str) -> str:
    return style(text, "1;32")


def yellow(text: str) -> str:
    return style(text, "1;33")


def cyan(text: str) -> str:
    return style(text, "1;36")


def dim(text: str) -> str:
    return style(text, "2")


def severity_badge(severity: str) -> str:
    s = severity.upper()
    if severity == "Critical":
        return style(f" {s} ", "1;97;41")
    if severity == "High":
        return style(f" {s} ", "1;30;43")
    if severity == "Medium":
        return style(f" {s} ", "1;34")
    if severity == "Low":
        return style(f" {s} ", "2;37")
    return s


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def dump_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def load_fixtures() -> dict[str, Any]:
    return load_json(DATA_DIR / "benign_fixtures.json")


def load_advisories() -> dict[str, Any]:
    return load_json(DATA_DIR / "advisory_catalog.json")


def unified_diff(before: str, after: str, from_name: str, to_name: str) -> str:
    lines = list(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=from_name,
            tofile=to_name,
        )
    )
    out = []
    for line in lines:
        raw = line.rstrip("\n")
        if raw.startswith("+++") or raw.startswith("---"):
            out.append(bold(raw))
        elif raw.startswith("+"):
            out.append(green(raw))
        elif raw.startswith("-"):
            out.append(red(raw))
        elif raw.startswith("@@"):
            out.append(cyan(raw))
        else:
            out.append(raw)
    return "\n".join(out)


def print_banner(title: str, subtitle: str = "") -> None:
    line = "=" * 72
    print(cyan(line))
    print(bold(f"  {title}"))
    if subtitle:
        print(dim(f"  {subtitle}"))
    print(cyan(line))
