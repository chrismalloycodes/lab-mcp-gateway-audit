"""Corelight-style 15-dependency-set drift visualizer for uvx and npx runners."""
from __future__ import annotations

from tooling.common import bold, cyan, dim, green, load_fixtures, red


def show_drift_simulation(pinned: bool = False) -> dict[str, int]:
    sim = load_fixtures()["corelight_drift_simulation"]
    if not pinned:
        print(bold("  Simulated 5-week startup resolution — UNPINNED uvx/npx runners:"))
        seen = set()
        for entry in sim["sets"]:
            seen.add(entry["hash"])
            pkg_line = ", ".join(entry["packages"])
            print(
                f"    Week {entry['week']} Run {entry['run']}  "
                + red(entry["hash"])
                + dim(f"  [{pkg_line}]")
            )
        print(red(f"  Result: {len(seen)} distinct dependency sets resolved in 5 weeks (DRIFT!)."))
        return {"distinct_hashes": len(seen)}
    else:
        ps = sim["pinned_set"]
        pkg_line = ", ".join(ps["packages"])
        print(bold("  Simulated 5-week startup resolution — PINNED uvx --locked / npx package-lock:"))
        for wk in range(1, 6):
            print(
                f"    Week {wk} Run 1-3  "
                + green(ps["hash"])
                + dim(f"  [{pkg_line}]")
            )
        print(green("  Result: 1 immutable dependency set across all 5 weeks (LOCKED)."))
        return {"distinct_hashes": 1}


if __name__ == "__main__":
    show_drift_simulation(pinned=False)
    print(cyan("-" * 64))
    show_drift_simulation(pinned=True)
