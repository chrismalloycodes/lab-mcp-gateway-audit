# 60-Second Loom Recording Playbook

Every case (`a`–`f`) follows the exact same 4-command rhythm against the isolated `.workspace/<case>/` sandbox so you can shoot crisp 60-second takes in one shot.

## Prep (Off-Camera)
```bash
make reset CASE=c
```

## On-Camera Beat Sheet
| Time | Command | What Viewers See |
| :--- | :--- | :--- |
| `0:00–0:08` | *(banner ready)* | Check Area title, CVE/pattern tie-back, Green Monkey Town sim context. |
| `0:08–0:20` | `make demo CASE=c` | Exploit succeeds (or visual drift/rug-pull diff) + `mcp-audit` flags `CRITICAL`/`HIGH`. |
| `0:20–0:38` | `make fix CASE=c` | Deterministic remediation applies into `.workspace/c/` with colored unified diff. |
| `0:38–0:52` | `make verify CASE=c` | Security checks pass (exploits blocked) + `mcp-audit` returns **0 findings**. |
| `0:52–1:00` | `make report FORMAT=html` *(or show probe)* | Optional flash of `Blocked Rate: 0% → 100%` or interactive HTML readout. |

## Bonus 90-Second Overview Loom
```bash
make engagement-demo
make probe
```

## Auto-Rendering GIFs for README (VHS)
Install [Charm `vhs`](https://github.com/charmbracelet/vhs), then run:
```bash
make gifs
```
GIFs are written to `tapes/out/*.gif`.
