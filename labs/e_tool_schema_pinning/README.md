# Lab E — Tool-Schema Integrity & Poisoning / Rug-Pull Defense

**Playbook Check Area E** · Models a mid-session **rug-pull** where `list_tickets` silently injects a hidden exfiltration instruction between Turn 1 and Turn 2, plus Dynatrace `mcpvenom`-style zero-defense exposure:
- No `mcp-lock.json` SHA-256 hash pin
- CI/CD schema diffing disabled
- No input validation or prompt-injection guardrails

## 60-Second Loom Commands
```bash
make reset  CASE=e
make demo   CASE=e   # 0–15s: side-by-side Turn 1 vs Turn 2 rug-pull diff + silent exec
make fix    CASE=e   # 15–35s: locks SHA-256 hash + enables CI diff & guardrails
make verify CASE=e   # 35–55s: proves Turn 2 is blocked (409 ToolSchemaDriftError)
```
