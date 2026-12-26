"""Render Section 4 Executive Reports in Markdown (default) or self-contained HTML."""
from __future__ import annotations

import html
from typing import Any


def _delta_rows(before: dict[str, Any], after: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not after:
        return [{**f, "delta": "OPEN"} for f in before["findings"]]
    after_rules = {f["rule_id"] for f in after["findings"]}
    rows = []
    for f in before["findings"]:
        status = "STILL OPEN" if f["rule_id"] in after_rules else "REMEDIATED"
        rows.append({**f, "delta": status})
    return rows


def render_markdown_report(
    before: dict[str, Any],
    after: dict[str, Any] | None = None,
    probe_summary: dict[str, Any] | None = None,
) -> str:
    c = before["counts"]
    org = before["organization"]
    delta = _delta_rows(before, after)
    top3 = before["findings"][:3]

    lines = [
        f"# MCP Gateway AuthZ & Tool-Hash Pinning Audit — Executive Report",
        "",
        f"**Client:** {org} (Synthetic Simulation)  ",
        f"**Playbook:** 2026-12-25 MCP Gateway AuthZ & Tool-Hash Pinning Audit Playbook  ",
        f"**Mode:** {before['scope']['mode']}  ",
        f"**Baseline Scan:** `{before['scanned_at']}`",
        "",
        "> **Safety Notice:** Generated exclusively from synthetic fixtures for `lab-mcp-gateway-audit`. No live customer data or raw secrets appear in this report.",
        "",
        "## 4.1 Executive Risk Summary",
        "",
        f"- **Overall Security Posture Rating:** **{before['posture_rating']}**"
        + (f" → **{after['posture_rating']}** (post-remediation)" if after else ""),
        f"- **Scope Reviewed:** {before['scope']['mcp_configs']} MCP config(s), {before['scope']['inventories']} version inventory(ies), {before['scope']['runner_manifests']} runner manifest(s).",
        f"- **Baseline Finding Counts:** {c['Critical']} Critical · {c['High']} High · {c['Medium']} Medium · {c['Low']} Low",
    ]
    if after:
        ac = after["counts"]
        lines.append(
            f"- **Post-Remediation Counts:** {ac['Critical']} Critical · {ac['High']} High · {ac['Medium']} Medium · {ac['Low']} Low"
        )
    if probe_summary:
        lines.append(
            f"- **Synthetic Probe Scorecard (`mcp-probe`):** Blocked Rate **{probe_summary['vuln_blocked_pct']}% → {probe_summary['fixed_blocked_pct']}%** ({probe_summary['total_probes']} probes)"
        )

    lines.extend(["", "### Top 3 Immediate Risks"])
    for idx, item in enumerate(top3, 1):
        lines.append(f"{idx}. **{item['title']}** (`{item['severity']}`, Area {item['area']}) — {item['impact']}")

    lines.extend([
        "",
        "### Estimated Questionnaire / Audit Readiness Impact",
        "Closing the Critical and High findings across ContextForge/MCP version baselines, OAuth DCR hardening, `uvx`/`npx` pinning, SHA-256 tool-description hash pinning, and JSON-RPC tenant authorization clears the core blockers found in Series B+ enterprise security questionnaires and red-team reviews.",
        "",
        "## 4.2 Finding Cards",
        "",
    ])

    for f in delta:
        lines.extend([
            f"### {f['id']}: {f['title']} `[{f['delta']}]`",
            "",
            "| Field | Content |",
            "| :--- | :--- |",
            f"| **ID & Title** | {f['id']}: {f['title']} |",
            f"| **Severity & Check Area** | {f['severity']} · Area {f['area']} |",
            f"| **Evidence** | `{f['evidence']}` |",
            f"| **Impact** | {f['impact']} |",
            f"| **Recommended Fix** | {f['recommended_fix']} |",
            f"| **Effort Estimate** | {f['effort']} |",
            "",
        ])

    lines.extend([
        "## 4.3 Prioritized 30-Day Remediation Roadmap",
        "",
        "- **Week 1 (Immediate Containment — Critical):** Upgrade ContextForge (`>=1.2.0`), `mcp-atlassian` (`>=3.1.0`), `mcp-memory-service` (`>=2.4.0`), MongoDB MCP (`>=1.5.2`), Agent Mesh (`>=1.8.4`); set `MCP_DCR_REGISTRATION_KEY` or disable open DCR; rotate hardcoded `mcp.json` secrets.",
        "- **Week 2 (Integrity & Runner Hardening — High):** Pin all `uvx`/`npx` invocations and container `sha256:` digests; enforce SHA-256 tool-description hash pinning (`mcp-lock.json`); wire `mcp-pin diff` into CI/CD; enforce server-side tool allow-lists.",
        "- **Week 3 (Multi-Tenant AuthZ — High):** Enforce OAuth 2.1 `aud`/scope binding and JSON-RPC tool-level authorization rather than HTTP-path-only rules.",
        "- **Week 4 (Verification & Audit Readiness — Medium/Low):** Enable structured tenant/tool/hash audit logs, re-run `mcp-audit` to confirm 0 Critical/High findings, and capture evidence for customer security questionnaires.",
        "",
    ])
    return "\n".join(lines)


def render_html_report(
    before: dict[str, Any],
    after: dict[str, Any] | None = None,
    probe_summary: dict[str, Any] | None = None,
) -> str:
    """Emit a single self-contained HTML report with zero external dependencies."""
    org = html.escape(before["organization"])
    c = before["counts"]
    ac = after["counts"] if after else None
    delta = _delta_rows(before, after)

    cards_html = []
    for f in delta:
        sev_cls = f["severity"].lower()
        status_cls = "remediated" if f["delta"] == "REMEDIATED" else "open"
        cards_html.append(f"""
        <article class="card" data-severity="{sev_cls}" data-status="{status_cls}">
          <div class="card-head">
            <div>
              <span class="badge sev-{sev_cls}">{html.escape(f['severity'].upper())}</span>
              <span class="badge area">Area {html.escape(f['area'])}</span>
              <h3>{html.escape(f['id'])}: {html.escape(f['title'])}</h3>
            </div>
            <span class="status {status_cls}">{html.escape(f['delta'])}</span>
          </div>
          <dl>
            <dt>Evidence (Redacted)</dt><dd><code>{html.escape(f['evidence'])}</code></dd>
            <dt>Impact</dt><dd>{html.escape(f['impact'])}</dd>
            <dt>Recommended Fix</dt><dd>{html.escape(f['recommended_fix'])}</dd>
            <dt>Effort Estimate</dt><dd>{html.escape(f['effort'])}</dd>
          </dl>
        </article>""")

    probe_html = ""
    if probe_summary:
        vp = probe_summary["vuln_blocked_pct"]
        fp = probe_summary["fixed_blocked_pct"]
        probe_html = f"""
        <section class="panel">
          <h2>Synthetic Probe Scorecard (<code>mcp-probe</code>)</h2>
          <div class="score-grid">
            <div>
              <div class="muted">Vulnerable Baseline Blocked Rate</div>
              <div class="big red">{vp}%</div>
              <div class="bar"><div class="fill red-bg" style="width:{vp}%"></div></div>
            </div>
            <div>
              <div class="muted">Remediated Target Blocked Rate</div>
              <div class="big green">{fp}%</div>
              <div class="bar"><div class="fill green-bg" style="width:{fp}%"></div></div>
            </div>
          </div>
        </section>"""

    post_kpi = ""
    if ac:
        post_kpi = f"""
        <div class="kpi">
          <div class="label">Post-Remediation</div>
          <div class="val green">{ac['Critical']}C · {ac['High']}H · {ac['Medium']}M</div>
          <div class="sub">Posture: {html.escape(after['posture_rating'])}</div>
        </div>"""

    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>MCP Audit Executive Report — {org}</title>
  <style>
    :root {{ --bg:#0d1117; --surface:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --red:#f85149; --amber:#d29922; --green:#3fb950; }}
    html[data-theme="light"] {{ --bg:#f6f8fa; --surface:#ffffff; --border:#d0d7de; --fg:#1f2328; --muted:#57606a; --accent:#0969da; --red:#cf222e; --amber:#9a6700; --green:#1a7f37; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }}
    header {{ border-bottom:1px solid var(--border); background:var(--surface); padding:24px 32px; display:flex; justify-content:space-between; align-items:center; gap:16px; }}
    main {{ max-width:1080px; margin:0 auto; padding:24px; }}
    .notice {{ border:1px solid var(--amber); background:rgba(210,153,34,0.12); padding:12px 16px; border-radius:8px; margin-bottom:20px; font-size:0.9rem; }}
    .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin:20px 0; }}
    .kpi, .panel, .card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:16px; }}
    .kpi .label, .muted {{ color:var(--muted); font-size:0.82rem; text-transform:uppercase; letter-spacing:0.04em; }}
    .kpi .val {{ font-size:1.65rem; font-weight:700; margin:6px 0 2px; }}
    .big {{ font-size:2.2rem; font-weight:800; }}
    .red {{ color:var(--red); }} .green {{ color:var(--green); }}
    .bar {{ height:10px; background:var(--border); border-radius:999px; overflow:hidden; margin-top:8px; }}
    .fill {{ height:100%; }} .red-bg {{ background:var(--red); }} .green-bg {{ background:var(--green); }}
    .score-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}
    .filters {{ display:flex; gap:8px; margin:16px 0; flex-wrap:wrap; }}
    button {{ cursor:pointer; background:var(--surface); color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:6px 12px; font-weight:600; }}
    button.active {{ border-color:var(--accent); color:var(--accent); }}
    .card {{ margin-bottom:14px; }}
    .card-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:12px; }}
    .card h3 {{ margin:8px 0 4px; font-size:1.05rem; }}
    .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:700; margin-right:6px; }}
    .sev-critical {{ background:rgba(248,81,73,0.2); color:var(--red); }}
    .sev-high {{ background:rgba(210,153,34,0.22); color:var(--amber); }}
    .sev-medium {{ background:rgba(88,166,255,0.2); color:var(--accent); }}
    .sev-low {{ background:rgba(139,148,158,0.2); color:var(--muted); }}
    .area {{ border:1px solid var(--border); color:var(--muted); }}
    .status {{ font-size:0.75rem; font-weight:800; padding:4px 10px; border-radius:6px; }}
    .status.remediated {{ background:rgba(63,185,80,0.2); color:var(--green); }}
    .status.open {{ background:rgba(248,81,73,0.18); color:var(--red); }}
    dl {{ display:grid; grid-template-columns:160px 1fr; gap:6px 14px; margin:12px 0 0; font-size:0.9rem; }}
    dt {{ color:var(--muted); font-weight:600; }} dd {{ margin:0; }}
    code {{ background:rgba(110,118,129,0.2); padding:1px 5px; border-radius:4px; word-break:break-word; }}
    @media (max-width:700px) {{ .score-grid, dl {{ grid-template-columns:1fr; }} }}
  </style>
</head>
<body>
  <header>
    <div>
      <div class="muted">2026-12-25 MCP Gateway AuthZ &amp; Tool-Hash Pinning Audit</div>
      <h1 style="margin:4px 0 0;">{org} — Executive Readout</h1>
    </div>
    <button id="themeBtn" onclick="toggleTheme()">Light / Dark</button>
  </header>
  <main>
    <div class="notice"><strong>Simulation Notice:</strong> Generated from synthetic local fixtures in <code>lab-mcp-gateway-audit</code>. No live vulnerable services were deployed and no real customer data or secrets are used.</div>
    <section class="kpis">
      <div class="kpi">
        <div class="label">Baseline Posture</div>
        <div class="val red">{html.escape(before['posture_rating'])}</div>
        <div class="sub">{before['total_findings']} total findings</div>
      </div>
      <div class="kpi">
        <div class="label">Baseline Counts</div>
        <div class="val">{c['Critical']}C · {c['High']}H · {c['Medium']}M</div>
        <div class="sub">{c['Low']} Low</div>
      </div>
      {post_kpi}
      <div class="kpi">
        <div class="label">Scope Reviewed</div>
        <div class="val">{before['scope']['mcp_configs']} / {before['scope']['runner_manifests']}</div>
        <div class="sub">MCP configs / manifests (read-only)</div>
      </div>
    </section>
    {probe_html}
    <section style="margin-top:24px;">
      <h2>4.2 Finding Cards &amp; Remediation Delta</h2>
      <div class="filters">
        <button class="active" onclick="filterCards('all', this)">All ({len(delta)})</button>
        <button onclick="filterCards('critical', this)">Critical ({c['Critical']})</button>
        <button onclick="filterCards('high', this)">High ({c['High']})</button>
        <button onclick="filterCards('medium', this)">Medium ({c['Medium']})</button>
        <button onclick="filterCards('remediated', this)">Remediated</button>
      </div>
      <div id="cards">{"".join(cards_html)}</div>
    </section>
    <section class="panel" style="margin-top:24px;">
      <h2>4.3 Prioritized 30-Day Remediation Roadmap</h2>
      <ul>
        <li><strong>Week 1 (Immediate Containment — Critical):</strong> Patch ContextForge, mcp-atlassian, mcp-memory-service, MongoDB MCP, Agent Mesh; set <code>MCP_DCR_REGISTRATION_KEY</code> or disable open DCR; rotate hardcoded secrets.</li>
        <li><strong>Week 2 (Integrity &amp; Runner Hardening — High):</strong> Pin <code>uvx</code>/<code>npx</code> invocations and container <code>sha256:</code> digests; enforce SHA-256 tool-description hash pinning; implement server-side tool allow-lists.</li>
        <li><strong>Week 3 (Multi-Tenant AuthZ — High):</strong> Enforce OAuth 2.1 <code>aud</code>/scope binding and JSON-RPC tool-level authorization.</li>
        <li><strong>Week 4 (Verification &amp; Audit Readiness — Medium/Low):</strong> Enable structured audit logs, re-run <code>mcp-audit</code> to confirm 0 Critical/High findings, and archive evidence for security questionnaires.</li>
      </ul>
    </section>
  </main>
  <script>
    function toggleTheme() {{
      const el = document.documentElement;
      el.dataset.theme = el.dataset.theme === 'dark' ? 'light' : 'dark';
    }}
    function filterCards(mode, btn) {{
      document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.card').forEach(card => {{
        const show = mode === 'all' || card.dataset.severity === mode || card.dataset.status === mode;
        card.style.display = show ? 'block' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
