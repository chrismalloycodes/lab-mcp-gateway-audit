# Lab C — OAuth Dynamic Client Registration (DCR) Hardening

**Playbook Check Area C** · Models the `doobidoo/mcp-memory-service` (`CVE-2026-157275`, CVSS 9.3, `GHSA-5p27-64mv-pr73`) open DCR bypass pattern:
- `MCP_DCR_REGISTRATION_KEY` unset
- Public/unrestricted `/register` endpoint
- Wildcard `redirect_uris` & unverified client metadata accepted

## 60-Second Loom Commands
```bash
make reset  CASE=c
make demo   CASE=c   # 0–15s: anonymous caller registers rogue client
make fix    CASE=c   # 15–35s: enables secret-ref DCR key + exact allow-list
make verify CASE=c   # 35–55s: proves 401/403/400 on rogue attempts & 201 on valid client
```
