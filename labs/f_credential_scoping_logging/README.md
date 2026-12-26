# Lab F — Credential Scoping, Secret Isolation & Audit Logging

**Playbook Check Area F** · Demonstrates Green Monkey Town's credential hygiene remediation:
- Shared, long-lived admin PAT across tools/users → per-tool, read-only, 15m TTL, tenant-scoped creds
- Plaintext fake API keys/DB URIs in `mcp.json` → `${env:...}` / `vault://...` runtime injection (scanner always redacts evidence!)
- Incomplete audit log event → full structured JSON attribution (`caller_id`, `tenant_id`, `tool_name`, `schema_hash`, `timestamp`, `decision`)

## 60-Second Loom Commands
```bash
make reset  CASE=f
make demo   CASE=f   # 0–15s: scanner flags redacted plaintext secrets + overbroad PAT + log gaps
make fix    CASE=f   # 15–35s: replaces w/ vault/env refs, least-privilege creds, full log schema
make verify CASE=f   # 35–55s: proves 0 plaintext secrets, complete audit schema, 0 findings
```
