# Prioritized 30-Day Remediation Roadmap — Green Monkey Town

Maps directly to Section 4.3 of the *2026-12-25 MCP Gateway AuthZ & Tool-Hash Pinning Audit Playbook*.

## Week 1 — Immediate Containment (Critical)
- Upgrade `ibm-contextforge` to `>=1.2.0`, `doobidoo/mcp-memory-service` to `>=2.4.0`, `mcp-atlassian` to `>=3.1.0`, `mongodb-mcp` to `>=1.5.2`, and `agent-mesh` to `>=1.8.4`.
- Bind `mcp-memory-service` strictly to `127.0.0.1` / internal service mesh.
- Configure `MCP_DCR_REGISTRATION_KEY` via secret manager (or disable open DCR entirely).
- Rotate fake/hardcoded credentials in `mcp.json` and move to `${env:...}` / `vault://...` runtime injection.

## Week 2 — Integrity & Runner Hardening (High)
- Pin all `uvx` invocations (`--locked`, exact `==version`) and `npx` invocations (`@version`, `package-lock.json`, `--offline`).
- Replace `:latest` tags in Dockerfiles, K8s deployments, and Helm values with immutable `@sha256:...` digests.
- Generate `mcp-lock.json` via `mcp-pin lock`, wire `mcp-pin diff` into CI/CD, and enforce input validation / injection guardrails.
- Enforce server-side canonical deny-by-default tool allow-lists.

## Week 3 — Multi-Tenant AuthZ (High)
- Enforce OAuth 2.1 `aud` matching and narrow per-tool scopes (reject wildcard `*`).
- Replace HTTP-path-only gateway authorization with JSON-RPC method/tool-name policy checks bound to caller `tenant_id`.

## Week 4 — Verification & Audit Readiness (Medium / Low)
- Emit structured JSON audit logs with `caller_id`, `tenant_id`, `tool_name`, `schema_hash`, `timestamp`, and `decision`.
- Register shadow servers in `version-inventory.json`.
- Re-run `mcp-audit` + `mcp-probe` to confirm 0 Critical/High findings and `100%` blocked rate.
- Archive `sample-executive-report.md` and `sample-executive-report.html` for enterprise customer security questionnaires.
