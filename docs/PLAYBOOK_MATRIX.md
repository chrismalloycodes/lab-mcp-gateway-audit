# Playbook Traceability Matrix (2026-12-25)

Maps every single checklist row across Check Areas A–F of the audit playbook to its rule module, lab, probe, and verification command.

| Area | Checklist Row | Rule ID(s) | Lab | Probe ID |
| :--- | :--- | :--- | :--- | :--- |
| A | IBM ContextForge (`1.0.x–1.1.x`) | `A-CVE-ibm-contextforge` | `labs/a_version_cve_baseline` | `A1` |
| A | `doobidoo/mcp-memory-service` | `A-CVE-doobidoo-mcp-memory-service` | `labs/a_version_cve_baseline` | `A2` |
| A | `mcp-atlassian` (35 CVEs incl. CVSS 10) | `A-CVE-mcp-atlassian` | `labs/a_version_cve_baseline` | `A3` |
| A | MongoDB MCP & Agent Mesh | `A-CVE-mongodb-mcp`, `A-CVE-agent-mesh` | `labs/a_version_cve_baseline` | `A4` |
| A | Uninventoried / shadow MCP servers | `A-SHADOW-*` | `labs/a_version_cve_baseline` | `A5` |
| B | Central broker tenant isolation | `B-TENANT-ISOLATION` | `labs/b_multitenant_authz` | `B1` |
| B | JSON-RPC tool-level authorization | `B-JSONRPC-TOOL-AUTHZ`, `B-GW-PATH-ONLY-CONF` | `labs/b_multitenant_authz` | `B2` |
| B | Allow-list policy enforcement | `B-ALLOWLIST-BYPASS` | `labs/b_multitenant_authz` | `B3`, `B4` |
| B | OAuth 2.1 `aud` & scope binding | `B-OAUTH-AUD-SCOPE` | `labs/b_multitenant_authz` | `B5` |
| C | `MCP_DCR_REGISTRATION_KEY` setting | `C-DCR-KEY-UNSET` | `labs/c_oauth_dcr_hardening` | `C1` |
| C | Registration endpoint exposure | `C-DCR-OPEN-EXPOSURE` | `labs/c_oauth_dcr_hardening` | `C1` |
| C | Redirect URI & client metadata validation | `C-DCR-REDIRECT-WILDCARD` | `labs/c_oauth_dcr_hardening` | `C2`, `C3` |
| D | `uvx` / `npx` invocation pinning | `D-UNPINNED-UVX-*`, `D-UNPINNED-NPX-*` | `labs/d_runner_supply_chain` | `D1` |
| D | Container base & runtime integrity | `D-DOCKER-LATEST-*`, `D-DOCKER-RUNTIME-INSTALL-*`, `D-K8S-LATEST-*` | `labs/d_runner_supply_chain` | `D2` |
| D | Package provenance & registry controls | `D-REGISTRY-PROVENANCE`, `D-K8S-REGISTRY-*` | `labs/d_runner_supply_chain` | `D2` |
| E | SHA-256 tool-description hash pinning | `E-HASH-PIN-MISSING`, `E-TOOL-UNPINNED-*`, `E-TOOL-DRIFT-*` | `labs/e_tool_schema_pinning` | `E1` |
| E | Schema diffing in CI/CD | `E-CI-SCHEMA-DIFF` | `labs/e_tool_schema_pinning` | `E2` |
| E | Baseline defensive guardrails | `E-GUARDRAILS-MISSING` | `labs/e_tool_schema_pinning` | `E2` |
| F | Least-privilege upstream tokens | `F-OVERBROAD-CRED-*` | `labs/f_credential_scoping_logging` | `F2` |
| F | Secret isolation in runtime | `F-PLAINTEXT-SECRET-*` | `labs/f_credential_scoping_logging` | `F1` |
| F | Audit logging readiness | `F-AUDIT-LOG-GAP` | `labs/f_credential_scoping_logging` | `F3` |
