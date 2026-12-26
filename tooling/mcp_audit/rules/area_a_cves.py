"""Area A: Version & CVE Exposure Baseline rules."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from tooling.common import load_advisories


def _parse_semver(version: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", str(version))]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])


def _is_below(version: str, fixed_version: str) -> bool:
    return _parse_semver(version) < _parse_semver(fixed_version)


def check_area_a(target: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    catalog = load_advisories()["advisories"]
    by_component = {entry["component"]: entry for entry in catalog}

    inventory_files = list(target.rglob("version-inventory.json"))
    known_servers: set[str] = set()

    for inv_path in inventory_files:
        try:
            data = json.loads(inv_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for item in data.get("components", []):
            name = item.get("name", "")
            version = item.get("version", "0.0.0")
            bind = item.get("bind_address", "127.0.0.1")
            known_servers.add(name)
            if name in by_component:
                adv = by_component[name]
                vulnerable = _is_below(version, adv["fixed_version"])
                exposed_memory = name == "doobidoo/mcp-memory-service" and bind not in ("127.0.0.1", "localhost")
                if vulnerable or exposed_memory:
                    cve_str = ", ".join(adv["cves"])
                    rel = inv_path.relative_to(target)
                    ev = f"{rel}: {name}@{version} (bind={bind}, bulletin={adv['bulletin']})"
                    findings.append({
                        "rule_id": f"A-CVE-{name.replace('/', '-')}",
                        "title": f"Vulnerable {adv['display_name']} version ({version})",
                        "severity": adv["severity"],
                        "area": "A",
                        "evidence": ev,
                        "impact": f"{adv['summary']} ({cve_str}, CVSS {adv['cvss']}).",
                        "recommended_fix": f"Upgrade {name} to >= {adv['fixed_version']} and bind non-public services to 127.0.0.1 or isolate behind tenant authz.",
                        "effort": "Quick Win (<1 day)" if not exposed_memory else "Small (1-3 days)",
                    })

    # Shadow / uninventoried MCP servers inside mcp.json files
    if known_servers:
        for cfg_path in target.rglob("mcp.json"):
            try:
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            except Exception:
                continue
            servers = cfg.get("mcpServers", {})
            for srv_name in servers:
                if srv_name not in known_servers:
                    rel = cfg_path.relative_to(target)
                    findings.append({
                        "rule_id": f"A-SHADOW-{srv_name}",
                        "title": f"Uninventoried / shadow MCP server '{srv_name}'",
                        "severity": "Medium",
                        "area": "A",
                        "evidence": f"{rel}: mcpServers.{srv_name} missing from version-inventory.json",
                        "impact": "Shadow MCP servers bypass version tracking, CVE patching, and owner accountability.",
                        "recommended_fix": f"Register '{srv_name}' in version-inventory.json with owner, pinned version, and digest—or remove it.",
                        "effort": "Quick Win (<1 day)",
                    })
    return findings
