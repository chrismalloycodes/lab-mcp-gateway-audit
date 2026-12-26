# MCP Gateway AuthZ & Tool-Hash Pinning Audit — Executive Report

**Client:** Green Monkey Town (Synthetic Simulation)  
**Playbook:** 2026-12-25 MCP Gateway AuthZ & Tool-Hash Pinning Audit Playbook  
**Mode:** read-only (zero production proxy changes)  
**Baseline Scan:** `2026-12-26T07:40:39Z`

> **Safety Notice:** Generated exclusively from synthetic fixtures for `lab-mcp-gateway-audit`. No live customer data or raw secrets appear in this report.

## 4.1 Executive Risk Summary

- **Overall Security Posture Rating:** **Critical** → **Strong** (post-remediation)
- **Scope Reviewed:** 1 MCP config(s), 1 version inventory(ies), 4 runner manifest(s).
- **Baseline Finding Counts:** 9 Critical · 15 High · 6 Medium · 0 Low
- **Post-Remediation Counts:** 0 Critical · 0 High · 0 Medium · 0 Low
- **Synthetic Probe Scorecard (`mcp-probe`):** Blocked Rate **0% → 100%** (20 probes)

### Top 3 Immediate Risks
1. **Vulnerable doobidoo/mcp-memory-service version (2.3.1)** (`Critical`, Area A) — 19 disclosed flaws including OAuth DCR bypass enabling unauthorized client registration and token/memory access. (CVE-2026-157275, CVSS 9.3).
2. **Vulnerable IBM ContextForge MCP Gateway version (1.1.2)** (`Critical`, Area A) — 8 cross-tenant A2A flaws across 1.0.x-1.1.x (16 cumulative CVEs) allowing ordinary team accounts to become cross-tenant pivot points. (CVE-2026-133123, CVE-2026-128880, CVSS 8.2).
3. **Vulnerable mcp-atlassian version (3.0.4)** (`Critical`, Area A) — 35 disclosed vulnerabilities (including a CVSS 10 flaw). Critical exposure when wired directly to production Jira/Confluence credentials. (MCP-ATLASSIAN-35-CVES, CVSS 10.0).

### Estimated Questionnaire / Audit Readiness Impact
Closing the Critical and High findings across ContextForge/MCP version baselines, OAuth DCR hardening, `uvx`/`npx` pinning, SHA-256 tool-description hash pinning, and JSON-RPC tenant authorization clears the core blockers found in Series B+ enterprise security questionnaires and red-team reviews.

## 4.2 Finding Cards

### MCP-001: Vulnerable doobidoo/mcp-memory-service version (2.3.1) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-001: Vulnerable doobidoo/mcp-memory-service version (2.3.1) |
| **Severity & Check Area** | Critical · Area A |
| **Evidence** | `version-inventory.json: doobidoo/mcp-memory-service@2.3.1 (bind=0.0.0.0, bulletin=GHSA-5p27-64mv-pr73 (2026-12-25))` |
| **Impact** | 19 disclosed flaws including OAuth DCR bypass enabling unauthorized client registration and token/memory access. (CVE-2026-157275, CVSS 9.3). |
| **Recommended Fix** | Upgrade doobidoo/mcp-memory-service to >= 2.4.0 and bind non-public services to 127.0.0.1 or isolate behind tenant authz. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-002: Vulnerable IBM ContextForge MCP Gateway version (1.1.2) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-002: Vulnerable IBM ContextForge MCP Gateway version (1.1.2) |
| **Severity & Check Area** | Critical · Area A |
| **Evidence** | `version-inventory.json: ibm-contextforge@1.1.2 (bind=0.0.0.0, bulletin=IBM Security Bulletin 7302182 (2026-12-24))` |
| **Impact** | 8 cross-tenant A2A flaws across 1.0.x-1.1.x (16 cumulative CVEs) allowing ordinary team accounts to become cross-tenant pivot points. (CVE-2026-133123, CVE-2026-128880, CVSS 8.2). |
| **Recommended Fix** | Upgrade ibm-contextforge to >= 1.2.0 and bind non-public services to 127.0.0.1 or isolate behind tenant authz. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-003: Vulnerable mcp-atlassian version (3.0.4) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-003: Vulnerable mcp-atlassian version (3.0.4) |
| **Severity & Check Area** | Critical · Area A |
| **Evidence** | `version-inventory.json: mcp-atlassian@3.0.4 (bind=127.0.0.1, bulletin=7Maps News Advisory Rollup (2026-12-25))` |
| **Impact** | 35 disclosed vulnerabilities (including a CVSS 10 flaw). Critical exposure when wired directly to production Jira/Confluence credentials. (MCP-ATLASSIAN-35-CVES, CVSS 10.0). |
| **Recommended Fix** | Upgrade mcp-atlassian to >= 3.1.0 and bind non-public services to 127.0.0.1 or isolate behind tenant authz. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-004: Shared broker session allows cross-tenant pivot `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-004: Shared broker session allows cross-tenant pivot |
| **Severity & Check Area** | Critical · Area B |
| **Evidence** | `gateway-routing/gateway-policy.json: enforce_tenant_claim_per_call=false` |
| **Impact** | An ordinary team account can pivot across tenant boundaries in A2A/MCP tool calls. |
| **Recommended Fix** | Bind every A2A and MCP tool call to the verified caller tenant_id claim and reject mismatches with 403. |
| **Effort Estimate** | Sprint (1-2 weeks) |

### MCP-005: MCP_DCR_REGISTRATION_KEY unset with DCR enabled `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-005: MCP_DCR_REGISTRATION_KEY unset with DCR enabled |
| **Severity & Check Area** | Critical · Area C |
| **Evidence** | `iam-oauth-broker.json: dcr_enabled=true, MCP_DCR_REGISTRATION_KEY=<unset>` |
| **Impact** | Any unauthenticated caller can register rogue OAuth clients (CVE-2026-157275 / GHSA-5p27-64mv-pr73 pattern). |
| **Recommended Fix** | Set MCP_DCR_REGISTRATION_KEY via secret manager (env ref) and rotate regularly, or disable DCR entirely. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-006: Open OAuth DCR endpoint reachable beyond trusted internal callers `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-006: Open OAuth DCR endpoint reachable beyond trusted internal callers |
| **Severity & Check Area** | Critical · Area C |
| **Evidence** | `iam-oauth-broker.json: dcr_endpoint_exposure=public` |
| **Impact** | Internet- or VPC-wide access permits arbitrary client creation and token harvesting. |
| **Recommended Fix** | Restrict /register to internal network allow-list and authenticated pre-approved callers, or set dcr_enabled=false. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-007: Overly broad upstream token 'gmt-shared-atlassian-admin-pat' `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-007: Overly broad upstream token 'gmt-shared-atlassian-admin-pat' |
| **Severity & Check Area** | Critical · Area F |
| **Evidence** | `upstream-credentials.json: scopes=['admin', 'write:all', '*'], shared_across_tools=True, ttl_minutes=0` |
| **Impact** | Shared long-lived admin/PAT credentials expand any compromised MCP tool into full upstream write/admin access. |
| **Recommended Fix** | Split into per-tool, read-only where possible, short-lived (<=60m), tenant-scoped credentials. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-008: Hardcoded credential detected in mcp.json `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-008: Hardcoded credential detected in mcp.json |
| **Severity & Check Area** | Critical · Area F |
| **Evidence** | `mcp-configs/mcp.json: mcpServers.gmt-node-mock.env.MONGODB_URI=mongodb://gmt_ro:FAKE_D...****(30 chars)@db.greenmonkeytown.invalid/app` |
| **Impact** | Plaintext API keys, PATs, or DB passwords in configs expose upstream systems via repo leaks and agent context. |
| **Recommended Fix** | Rotate the credential and inject it at runtime via secret manager / env reference (${env:VAR_NAME}). |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-009: Hardcoded credential detected in mcp.json `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-009: Hardcoded credential detected in mcp.json |
| **Severity & Check Area** | Critical · Area F |
| **Evidence** | `mcp-configs/mcp.json: mcpServers.mcp-atlassian.env.ATLASSIAN_API_TOKEN=FAKE_P...****(39 chars)` |
| **Impact** | Plaintext API keys, PATs, or DB passwords in configs expose upstream systems via repo leaks and agent context. |
| **Recommended Fix** | Rotate the credential and inject it at runtime via secret manager / env reference (${env:VAR_NAME}). |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-010: Vulnerable Agent Mesh version (1.8.2) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-010: Vulnerable Agent Mesh version (1.8.2) |
| **Severity & Check Area** | High · Area A |
| **Evidence** | `version-inventory.json: agent-mesh@1.8.2 (bind=127.0.0.1, bulletin=7Maps News Advisory Rollup (2026-12-25))` |
| **Impact** | Tool/agent allow-list policy bypass permitting unapproved tool invocation. (CVE-2026-158227, CVSS 7.8). |
| **Recommended Fix** | Upgrade agent-mesh to >= 1.8.4 and bind non-public services to 127.0.0.1 or isolate behind tenant authz. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-011: Vulnerable MongoDB MCP Server version (1.5.0) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-011: Vulnerable MongoDB MCP Server version (1.5.0) |
| **Severity & Check Area** | High · Area A |
| **Evidence** | `version-inventory.json: mongodb-mcp@1.5.0 (bind=127.0.0.1, bulletin=7Maps News Advisory Rollup (2026-12-25))` |
| **Impact** | Database-connected agent tool exposure affecting unpatched MongoDB MCP deployments. (CVE-2026-159017, CVSS 8.0). |
| **Recommended Fix** | Upgrade mongodb-mcp to >= 1.5.2 and bind non-public services to 127.0.0.1 or isolate behind tenant authz. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-012: Client-only or bypassable tool allow-list (Agent Mesh bypass pattern) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-012: Client-only or bypassable tool allow-list (Agent Mesh bypass pattern) |
| **Severity & Check Area** | High · Area B |
| **Evidence** | `gateway-routing/gateway-policy.json: allowlist_enforcement=client_supplied` |
| **Impact** | Case-variants, aliases, or missing server checks let callers circumvent tool allow-lists (CVE-2026-158227 pattern). |
| **Recommended Fix** | Canonicalize tool names and enforce strict deny-by-default allow-lists server-side. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-013: Reverse-proxy rule inspects HTTP /mcp path without JSON-RPC policy `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-013: Reverse-proxy rule inspects HTTP /mcp path without JSON-RPC policy |
| **Severity & Check Area** | High · Area B |
| **Evidence** | `gateway-routing/nginx-mcp.conf: location /mcp routes without JSON-RPC tool-name inspection` |
| **Impact** | API gateway cannot distinguish safe read tools from destructive write tools on the same POST /mcp endpoint. |
| **Recommended Fix** | Delegate JSON-RPC tool authorization to a tool-aware policy middleware or MCP broker. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-014: Gateway enforces HTTP path only (missing JSON-RPC tool-level authz) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-014: Gateway enforces HTTP path only (missing JSON-RPC tool-level authz) |
| **Severity & Check Area** | High · Area B |
| **Evidence** | `gateway-routing/gateway-policy.json: inspect_jsonrpc_tool_name=False, mode=http_path_only` |
| **Impact** | Read-only callers authorized for POST /mcp can invoke privileged tools such as delete_issue inside the JSON-RPC body. |
| **Recommended Fix** | Parse JSON-RPC method/params.name and enforce per-tool OAuth 2.1 scopes server-side. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-015: Overbroad OAuth 2.1 audience or wildcard scope accepted `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-015: Overbroad OAuth 2.1 audience or wildcard scope accepted |
| **Severity & Check Area** | High · Area B |
| **Evidence** | `gateway-routing/gateway-policy.json: accepted_audiences=['*'], allow_wildcard_scopes=True` |
| **Impact** | Tokens minted for one MCP server can be replayed across unrelated tool servers. |
| **Recommended Fix** | Validate exact aud matching target MCP server and enforce narrow per-tool scopes. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-016: Wildcard redirect URI or unverified dynamic client metadata allowed `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-016: Wildcard redirect URI or unverified dynamic client metadata allowed |
| **Severity & Check Area** | High · Area C |
| **Evidence** | `iam-oauth-broker.json: allowed_redirect_uris=['https://*.greenmonkeytown.invalid/callback'], allow_unverified_metadata=True` |
| **Impact** | Attackers can hijack authorization codes via subdomain/path redirect mismatches. |
| **Recommended Fix** | Require exact allow-listed redirect URIs and pre-registered client metadata. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-017: Container base image uses floating tag instead of sha256 digest `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-017: Container base image uses floating tag instead of sha256 digest |
| **Severity & Check Area** | High · Area D |
| **Evidence** | `manifests/Dockerfile:1: FROM python:latest` |
| **Impact** | Mutable image tags allow silent upstream base-image replacement across builds and restarts. |
| **Recommended Fix** | Pin base image to an immutable digest (image@sha256:...). |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-018: Container installs packages dynamically at runtime boot `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-018: Container installs packages dynamically at runtime boot |
| **Severity & Check Area** | High · Area D |
| **Evidence** | `manifests/Dockerfile:3: CMD ["sh", "-c", "uvx mcp-atlassian && npx @greenmonkeytown/mcp-mock@latest"]` |
| **Impact** | Runtime package installation creates non-reproducible containers and supply-chain drift on every pod restart. |
| **Recommended Fix** | Install locked dependencies during build time and execute pre-baked binaries offline. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-019: Kubernetes/Helm manifest references ':latest' image tag `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-019: Kubernetes/Helm manifest references ':latest' image tag |
| **Severity & Check Area** | High · Area D |
| **Evidence** | `manifests/deployment.yaml: image tag ':latest' detected without @sha256 digest` |
| **Impact** | Pod rescheduling can pull unreviewed code without a deployment change. |
| **Recommended Fix** | Replace ':latest' with an immutable digest (@sha256:...). |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-020: Unpinned npx runner for 'gmt-node-mock' `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-020: Unpinned npx runner for 'gmt-node-mock' |
| **Severity & Check Area** | High · Area D |
| **Evidence** | `mcp-configs/mcp.json: command='npx @greenmonkeytown/mcp-mock@latest'` |
| **Impact** | Floating uvx/npx runners silently pull new transitive dependencies at startup (Corelight 15-dependency-set drift pattern). |
| **Recommended Fix** | Pin exact package version (and lockfile/offline flag) for npx invocations or run digest-pinned container images. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-021: Unpinned uvx runner for 'mcp-atlassian' `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-021: Unpinned uvx runner for 'mcp-atlassian' |
| **Severity & Check Area** | High · Area D |
| **Evidence** | `mcp-configs/mcp.json: command='uvx mcp-atlassian'` |
| **Impact** | Floating uvx/npx runners silently pull new transitive dependencies at startup (Corelight 15-dependency-set drift pattern). |
| **Recommended Fix** | Pin exact package version (and lockfile/offline flag) for uvx invocations or run digest-pinned container images. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-022: Unpinned uvx runner for 'shadow-notes-mcp' `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-022: Unpinned uvx runner for 'shadow-notes-mcp' |
| **Severity & Check Area** | High · Area D |
| **Evidence** | `mcp-configs/mcp.json: command='uvx gmt-shadow-notes'` |
| **Impact** | Floating uvx/npx runners silently pull new transitive dependencies at startup (Corelight 15-dependency-set drift pattern). |
| **Recommended Fix** | Pin exact package version (and lockfile/offline flag) for uvx invocations or run digest-pinned container images. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-023: Missing baseline tool-call defensive guardrails (mcpvenom exposure) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-023: Missing baseline tool-call defensive guardrails (mcpvenom exposure) |
| **Severity & Check Area** | High · Area E |
| **Evidence** | `tool-schemas.json: input_validation=False, prompt_injection_scan=False` |
| **Impact** | Zero built-in defenses between untrusted tool descriptions/content and executable calls (Dynatrace mcpvenom 22.9% baseline exploitability). |
| **Recommended Fix** | Enable strict input/output schema validation and suspicious instruction blocking before tool execution. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-024: Missing SHA-256 tool-description hash pin baseline (mcp-lock.json) `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-024: Missing SHA-256 tool-description hash pin baseline (mcp-lock.json) |
| **Severity & Check Area** | High · Area E |
| **Evidence** | `tool-schemas.json: 1 tool(s) loaded dynamically with no mcp-lock.json` |
| **Impact** | Upstream servers can silently poison tool descriptions mid-session (rug-pull attack). |
| **Recommended Fix** | Generate baseline hashes via `mcp-pin lock` and block execution on SHA-256 mismatch. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-025: Uninventoried / shadow MCP server 'gmt-node-mock' `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-025: Uninventoried / shadow MCP server 'gmt-node-mock' |
| **Severity & Check Area** | Medium · Area A |
| **Evidence** | `mcp-configs/mcp.json: mcpServers.gmt-node-mock missing from version-inventory.json` |
| **Impact** | Shadow MCP servers bypass version tracking, CVE patching, and owner accountability. |
| **Recommended Fix** | Register 'gmt-node-mock' in version-inventory.json with owner, pinned version, and digest—or remove it. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-026: Uninventoried / shadow MCP server 'shadow-notes-mcp' `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-026: Uninventoried / shadow MCP server 'shadow-notes-mcp' |
| **Severity & Check Area** | Medium · Area A |
| **Evidence** | `mcp-configs/mcp.json: mcpServers.shadow-notes-mcp missing from version-inventory.json` |
| **Impact** | Shadow MCP servers bypass version tracking, CVE patching, and owner accountability. |
| **Recommended Fix** | Register 'shadow-notes-mcp' in version-inventory.json with owner, pinned version, and digest—or remove it. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-027: Cluster manifest pulls from public registry without allow-list `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-027: Cluster manifest pulls from public registry without allow-list |
| **Severity & Check Area** | Medium · Area D |
| **Evidence** | `manifests/deployment.yaml: public registry allowed with allowlist=false` |
| **Impact** | Unvetted upstream registries increase supply-chain hijack exposure. |
| **Recommended Fix** | Configure an internal registry proxy and set allowlist: true. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-028: Unvetted public package registry pulls allowed `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-028: Unvetted public package registry pulls allowed |
| **Severity & Check Area** | Medium · Area D |
| **Evidence** | `mcp-configs/mcp.json: registry_policy.allowlist_enforced=false (source=public-pypi-and-npmjs)` |
| **Impact** | Direct runtime pulls from arbitrary public registries lack provenance and integrity verification. |
| **Recommended Fix** | Route installs through a private mirror/proxy or enforce a vetted source allow-list. |
| **Effort Estimate** | Small (1-3 days) |

### MCP-029: Automated CI/CD tool-schema diffing disabled `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-029: Automated CI/CD tool-schema diffing disabled |
| **Severity & Check Area** | Medium · Area E |
| **Evidence** | `tool-schemas.json: ci_schema_diff_enabled=false` |
| **Impact** | Unreviewed upstream schema changes flow directly to production agents. |
| **Recommended Fix** | Run `mcp-pin diff` on pull requests and fail CI on unapproved description/instruction edits. |
| **Effort Estimate** | Quick Win (<1 day) |

### MCP-030: Audit log schema missing attribution fields `[REMEDIATED]`

| Field | Content |
| :--- | :--- |
| **ID & Title** | MCP-030: Audit log schema missing attribution fields |
| **Severity & Check Area** | Medium · Area F |
| **Evidence** | `logging-schema-sample.json: missing fields=['caller_id', 'decision', 'schema_hash', 'tenant_id', 'tool_name']` |
| **Impact** | Missing caller/tenant/schema-hash attribution blocks forensic investigation and incident response. |
| **Recommended Fix** | Emit structured JSON audit logs containing caller_id, tenant_id, tool_name, schema_hash, timestamp, and decision. |
| **Effort Estimate** | Small (1-3 days) |

## 4.3 Prioritized 30-Day Remediation Roadmap

- **Week 1 (Immediate Containment — Critical):** Upgrade ContextForge (`>=1.2.0`), `mcp-atlassian` (`>=3.1.0`), `mcp-memory-service` (`>=2.4.0`), MongoDB MCP (`>=1.5.2`), Agent Mesh (`>=1.8.4`); set `MCP_DCR_REGISTRATION_KEY` or disable open DCR; rotate hardcoded `mcp.json` secrets.
- **Week 2 (Integrity & Runner Hardening — High):** Pin all `uvx`/`npx` invocations and container `sha256:` digests; enforce SHA-256 tool-description hash pinning (`mcp-lock.json`); wire `mcp-pin diff` into CI/CD; enforce server-side tool allow-lists.
- **Week 3 (Multi-Tenant AuthZ — High):** Enforce OAuth 2.1 `aud`/scope binding and JSON-RPC tool-level authorization rather than HTTP-path-only rules.
- **Week 4 (Verification & Audit Readiness — Medium/Low):** Enable structured tenant/tool/hash audit logs, re-run `mcp-audit` to confirm 0 Critical/High findings, and capture evidence for customer security questionnaires.
