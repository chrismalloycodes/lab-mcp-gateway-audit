"""Area D: Runner & Supply-Chain Integrity rules (uvx, npx, containers, registries)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

PINNED_NPM_RE = re.compile(r"@\d+\.\d+\.\d+")
PINNED_PY_RE = re.compile(r"==\d+\.\d+")


def _is_unpinned_command(command: str, args: list[str]) -> tuple[bool, str]:
    joined = " ".join([command] + [str(a) for a in args])
    if command == "uvx":
        if "--offline" in args or "--locked" in args:
            return False, joined
        # Look for package token without ==<version>
        non_flags = [str(a) for a in args if not str(a).startswith("-")]
        pkg = non_flags[0] if non_flags else ""
        if pkg and not PINNED_PY_RE.search(pkg) and not pkg.startswith("./"):
            return True, joined
    if command == "npx":
        non_flags = [str(a) for a in args if not str(a).startswith("-")]
        pkg = non_flags[0] if non_flags else ""
        if "@latest" in joined:
            return True, joined
        if "--offline" in args and "package-lock" in joined:
            return False, joined
        if pkg and not PINNED_NPM_RE.search(pkg) and "--offline" not in args:
            return True, joined
    return False, joined


def check_area_d(target: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    # 1. uvx / npx pinning in mcp.json and runner-config.json
    for cfg_path in list(target.rglob("mcp.json")) + list(target.rglob("runner-config.json")):
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        rel = cfg_path.relative_to(target)
        for srv_name, spec in cfg.get("mcpServers", {}).items():
            cmd = str(spec.get("command", ""))
            args = spec.get("args", [])
            unpinned, full_cmd = _is_unpinned_command(cmd, args)
            if unpinned:
                findings.append({
                    "rule_id": f"D-UNPINNED-{cmd.upper()}-{srv_name}",
                    "title": f"Unpinned {cmd} runner for '{srv_name}'",
                    "severity": "High",
                    "area": "D",
                    "evidence": f"{rel}: command='{full_cmd}'",
                    "impact": "Floating uvx/npx runners silently pull new transitive dependencies at startup (Corelight 15-dependency-set drift pattern).",
                    "recommended_fix": f"Pin exact package version (and lockfile/offline flag) for {cmd} invocations or run digest-pinned container images.",
                    "effort": "Quick Win (<1 day)",
                })
        # Check registry provenance controls if present
        registry = cfg.get("registry_policy", {})
        if registry and not registry.get("allowlist_enforced", False):
            findings.append({
                "rule_id": "D-REGISTRY-PROVENANCE",
                "title": "Unvetted public package registry pulls allowed",
                "severity": "Medium",
                "area": "D",
                "evidence": f"{rel}: registry_policy.allowlist_enforced=false (source={registry.get('source', 'public')})",
                "impact": "Direct runtime pulls from arbitrary public registries lack provenance and integrity verification.",
                "recommended_fix": "Route installs through a private mirror/proxy or enforce a vetted source allow-list.",
                "effort": "Small (1-3 days)",
            })

    # 2. Dockerfile :latest tags & runtime installs
    for df in target.rglob("Dockerfile*"):
        if df.name == "Dockerfile.lab":
            continue
        text = df.read_text(encoding="utf-8", errors="ignore")
        rel = df.relative_to(target)
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("FROM ") and "@sha256:" not in stripped:
                if ":latest" in stripped or ":" not in stripped.split()[1]:
                    findings.append({
                        "rule_id": f"D-DOCKER-LATEST-{df.name}",
                        "title": "Container base image uses floating tag instead of sha256 digest",
                        "severity": "High",
                        "area": "D",
                        "evidence": f"{rel}:{lineno}: {stripped}",
                        "impact": "Mutable image tags allow silent upstream base-image replacement across builds and restarts.",
                        "recommended_fix": "Pin base image to an immutable digest (image@sha256:...).",
                        "effort": "Quick Win (<1 day)",
                    })
            if stripped.startswith(("CMD ", "ENTRYPOINT ")) and ("pip install" in stripped or "npm install" in stripped or "uvx " in stripped or "npx " in stripped):
                findings.append({
                    "rule_id": f"D-DOCKER-RUNTIME-INSTALL-{df.name}",
                    "title": "Container installs packages dynamically at runtime boot",
                    "severity": "High",
                    "area": "D",
                    "evidence": f"{rel}:{lineno}: {stripped}",
                    "impact": "Runtime package installation creates non-reproducible containers and supply-chain drift on every pod restart.",
                    "recommended_fix": "Install locked dependencies during build time and execute pre-baked binaries offline.",
                    "effort": "Small (1-3 days)",
                })

    # 3. K8s / Helm YAML manifests (lightweight line scanner, zero PyYAML dependency)
    for yf in list(target.rglob("*.yaml")) + list(target.rglob("*.yml")):
        if yf.name == "docker-compose.yml" or yf.name == "mcp-security-gate.yml":
            continue
        text = yf.read_text(encoding="utf-8", errors="ignore")
        rel = yf.relative_to(target)
        if re.search(r"image:\s*['\"]?[^\s'\"]+:latest['\"]?", text):
            findings.append({
                "rule_id": f"D-K8S-LATEST-{yf.name}",
                "title": "Kubernetes/Helm manifest references ':latest' image tag",
                "severity": "High",
                "area": "D",
                "evidence": f"{rel}: image tag ':latest' detected without @sha256 digest",
                "impact": "Pod rescheduling can pull unreviewed code without a deployment change.",
                "recommended_fix": "Replace ':latest' with an immutable digest (@sha256:...).",
                "effort": "Quick Win (<1 day)",
            })
        if "registry_mirror:" in text and "public" in text.lower() and "allowlist: false" in text.lower():
            findings.append({
                "rule_id": f"D-K8S-REGISTRY-{yf.name}",
                "title": "Cluster manifest pulls from public registry without allow-list",
                "severity": "Medium",
                "area": "D",
                "evidence": f"{rel}: public registry allowed with allowlist=false",
                "impact": "Unvetted upstream registries increase supply-chain hijack exposure.",
                "recommended_fix": "Configure an internal registry proxy and set allowlist: true.",
                "effort": "Small (1-3 days)",
            })

    return findings
