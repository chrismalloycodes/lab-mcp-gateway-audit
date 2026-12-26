# Lab B — Multi-Tenant & Cross-Tenant AuthZ Isolation

**Playbook Check Area B** · Simulates Green Monkey Town's central MCP broker flaws:
1. Cross-tenant pivot (`tenant-alpha` reads `tenant-beta` confidential record `VINE-900`).
2. HTTP-path-only authz (`POST /mcp` allows read-only caller to call `delete_issue`).
3. Bypassable/client-supplied allow-list (Agent Mesh `CVE-2026-158227` pattern).
4. Wildcard OAuth 2.1 `aud`/`scope` acceptance.

## 60-Second Loom Commands
```bash
make reset  CASE=b
make demo   CASE=b   # 0–15s: shows cross-tenant leak + delete_issue bypass
make fix    CASE=b   # 15–35s: applies strict policy & middleware diff
make verify CASE=b   # 35–55s: proves 403 on unauthorized calls, 200 on valid read
```
