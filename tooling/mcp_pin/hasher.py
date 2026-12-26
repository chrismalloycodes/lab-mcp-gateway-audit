"""Canonical JSON hashing, lockfile verification, and semantic schema diffing."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_hash(tool: dict[str, Any]) -> str:
    payload = json.dumps(tool, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_lockfile(tools: list[dict[str, Any]], source: str = "tool-schemas.json") -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "algorithm": "sha256",
        "source": source,
        "tools": {t["name"]: canonical_hash(t) for t in sorted(tools, key=lambda x: x["name"])},
    }


def verify_against_lock(tools: list[dict[str, Any]], lock: dict[str, Any]) -> dict[str, Any]:
    pinned = lock.get("tools", {})
    ok: list[str] = []
    drifted: list[dict[str, str]] = []
    unpinned: list[dict[str, str]] = []

    current_names = set()
    for tool in tools:
        name = tool["name"]
        current_names.add(name)
        actual = canonical_hash(tool)
        if name not in pinned:
            unpinned.append({"name": name, "actual": actual})
        elif pinned[name] != actual:
            drifted.append({"name": name, "expected": pinned[name], "actual": actual})
        else:
            ok.append(name)

    removed = sorted(set(pinned.keys()) - current_names)
    return {
        "passed": not drifted and not unpinned and not removed,
        "ok": ok,
        "drifted": drifted,
        "unpinned": unpinned,
        "removed": removed,
    }


def diff_tools(before_tools: list[dict[str, Any]], after_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    b_map = {t["name"]: t for t in before_tools}
    a_map = {t["name"]: t for t in after_tools}
    changes: list[dict[str, Any]] = []
    for name in sorted(set(b_map) | set(a_map)):
        if name not in b_map:
            changes.append({"name": name, "type": "added", "after": a_map[name]})
        elif name not in a_map:
            changes.append({"name": name, "type": "removed", "before": b_map[name]})
        elif canonical_hash(b_map[name]) != canonical_hash(a_map[name]):
            changes.append({
                "name": name,
                "type": "modified",
                "before_hash": canonical_hash(b_map[name]),
                "after_hash": canonical_hash(a_map[name]),
                "before": b_map[name],
                "after": a_map[name],
            })
    return changes
