"""Apply deterministic copy-from-fixed remediation with colored unified diffs."""
from __future__ import annotations

import shutil
from pathlib import Path

from tooling.common import bold, cyan, green, unified_diff


def sync_remediation(vulnerable_dir: Path, fixed_dir: Path, workspace_dir: Path, dry_run: bool = False) -> list[str]:
    """Compare workspace_dir against fixed_dir, print diffs, and optionally apply fixes."""
    changed_files: list[str] = []
    if not workspace_dir.exists() and not dry_run:
        shutil.copytree(vulnerable_dir, workspace_dir)

    fixed_files = sorted(p for p in fixed_dir.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    for src in fixed_files:
        rel = src.relative_to(fixed_dir)
        dst = workspace_dir / rel
        after_text = src.read_text(encoding="utf-8", errors="ignore")
        before_text = dst.read_text(encoding="utf-8", errors="ignore") if dst.exists() else ""
        if before_text != after_text:
            changed_files.append(str(rel))
            print(bold(f"\n  File: {rel}"))
            print(unified_diff(before_text, after_text, f"vulnerable/{rel}", f"fixed/{rel}"))
            if not dry_run:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

    if not changed_files:
        print(green("  No changes needed — workspace already matches remediated baseline."))
    elif dry_run:
        print(cyan(f"\n  [DRY RUN] Would update {len(changed_files)} file(s)."))
    else:
        print(green(f"\n  ✓ Applied remediation to {len(changed_files)} file(s) in {workspace_dir}"))
    return changed_files
