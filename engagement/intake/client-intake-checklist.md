# Client Intake & Read-Only Access Checklist — Green Monkey Town

> **Simulation Notice:** 100% synthetic Day 1–3 intake packet for the fictional Series B company **Green Monkey Town**. No live write credentials or production data are collected.

- [x] **MCP Client & Server Configs:** `mcp-configs/mcp.json` (desktop, CLI, CI/CD, and server-side consolidated export)
- [x] **Component Version Inventory:** `version-inventory.json` (ContextForge, `doobidoo/mcp-memory-service`, `mcp-atlassian`, MongoDB MCP, Agent Mesh)
- [x] **IAM & OAuth Broker Settings:** `iam-oauth-broker.json` (`MCP_DCR_REGISTRATION_KEY` state, TTLs, `aud`, redirect URIs)
- [x] **Container & Runner Manifests:** `manifests/Dockerfile`, `manifests/deployment.yaml`, `manifests/values.yaml`, `manifests/mcp-gateway.tf`
- [x] **Gateway / API Routing Rules:** `gateway-routing/nginx-mcp.conf`, `gateway-routing/gateway-policy.json`
- [x] **Upstream Credential Mapping:** `upstream-credentials.json` (secret names & scopes only — zero raw values)
- [x] **Logging & Audit Pipeline Config:** `logging-schema-sample.json`
- [x] **Primary Contact & Escalation Window:** `contacts.md`
