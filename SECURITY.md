# Security & Safe-Use Policy

`lab-mcp-gateway-audit` is a local-only security simulation lab illustrating the *2026-12-25 MCP Gateway AuthZ & Tool-Hash Pinning Audit Playbook*.

## Rules & Boundaries

1. **Never deploy vulnerable labs publicly.** Every mock server, OAuth broker, and gateway in this repository is designed strictly for in-process execution or loopback-only (`127.0.0.1`) bindings. `docker-compose.yml` explicitly binds every exposed port to `127.0.0.1`.
2. **Zero real data or credentials.** All identities, tenants, tokens, secrets, tickets, and database records belong to the fictional **Green Monkey Town** organization. Every credential-like string uses an explicit non-functional prefix such as `FAKE_TOKEN_DO_NOT_USE_`, `FAKE_PAT_DO_NOT_USE_`, or `FAKE_DB_PASS_DO_NOT_USE_`.
3. **No real third-party exploit payloads.** Advisory entries in `data/advisory_catalog.json` model version/exposure checks and behavioral mock simulations rather than weaponized exploits against real vendor software.
4. **Redacted evidence only.** The diagnostic CLI (`mcp-audit`) masks secret-like values in terminal output, JSON exports, Markdown reports, and HTML reports. Never paste live customer secrets into `engagement/intake/`.
5. **Local Git / Read-Only Posture.** The sample CI workflow in `engagement/ci/mcp-security-gate.yml` is provided as a reference template for demonstrating automated PR gating.
