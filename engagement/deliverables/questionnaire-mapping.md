# Enterprise Security Questionnaire Readiness Mapping

| Questionnaire Topic | Playbook Area | Lab Proof | Evidence Artifact |
| :--- | :--- | :--- | :--- |
| Known CVE patching & asset inventory | Area A | `make verify CASE=a` | `version-inventory.json`, `mcp-audit` scan JSON |
| Multi-tenant isolation & RBAC/AuthZ | Area B | `make verify CASE=b` | `gateway-policy.json`, `mcp-probe` (`B1`–`B5`) |
| OAuth client onboarding / DCR controls | Area C | `make verify CASE=c` | `iam-oauth-broker.json`, `mcp-probe` (`C1`–`C3`) |
| Software supply-chain & build pinning | Area D | `make verify CASE=d` | Locked `mcp.json`, `@sha256:` digests, drift test |
| AI agent / tool-poisoning integrity | Area E | `make verify CASE=e` | `mcp-lock.json`, `mcp-pin diff`, Turn 2 block (`409`) |
| Secrets management & audit logging | Area F | `make verify CASE=f` | Redacted `mcp-audit` scan, structured log schema |
