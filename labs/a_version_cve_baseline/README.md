# Lab A — Version & CVE Exposure Baseline

**Playbook Check Area A** · Simulates Green Monkey Town's deployed version inventory against the December 2026 advisory catalog:
- **IBM ContextForge `1.1.2`** (`CVE-2026-133123` CVSS 8.2, `CVE-2026-128880`, IBM Security Bulletin 7302182)
- **`doobidoo/mcp-memory-service` `2.3.1`** (`CVE-2026-157275` CVSS 9.3, `GHSA-5p27-64mv-pr73`) + non-localhost bind
- **`mcp-atlassian` `3.0.4`** (35 vulnerabilities incl. CVSS 10)
- **MongoDB MCP `1.5.0`** (`CVE-2026-159017`) & **Agent Mesh `1.8.2`** (`CVE-2026-158227`)
- **Uninventoried / shadow server** `shadow-slack-bot` in `mcp.json`

## 60-Second Loom Commands
```bash
make reset  CASE=a   # off-camera
make demo   CASE=a   # 0–15s: mcp-audit flags 3 Critical, 2 High, 1 Medium
make fix    CASE=a   # 15–35s: applies patched version pins + inventory entry w/ diff
make verify CASE=a   # 35–55s: proves 0 Critical/High/Medium findings
```
