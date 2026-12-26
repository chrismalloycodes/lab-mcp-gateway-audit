# Post-Audit Remediation Sprint — Scope Template (Section 5)

**Client:** Green Monkey Town (Synthetic Example)  
**Trigger:** Immediately after Day 14 Executive Readout of the $3k–$7.5k diagnostic audit.  
**Format:** Fixed-fee or scoped hourly engineering sprint closing Week 1–3 findings.

## In-Scope Deliverables
- [ ] Upgrade patched gateway/MCP versions (ContextForge, `mcp-atlassian`, `mcp-memory-service`, MongoDB MCP, Agent Mesh).
- [ ] Configure `MCP_DCR_REGISTRATION_KEY` via secret manager and restrict `/register` + exact `redirect_uris`.
- [ ] Pin all `uvx` and `npx` invocations with lockfiles and container `@sha256:` digests.
- [ ] Deploy `mcp-pin` SHA-256 baseline (`mcp-lock.json`) and PR gate (`mcp-security-gate.yml`).
- [ ] Enable JSON-RPC tool-level authorization, per-call `tenant_id` binding, and strict OAuth 2.1 `aud`/scopes.
- [ ] Re-run `mcp-audit` and `mcp-probe` proving **0 Critical/High findings** and **100% blocked rate**.
