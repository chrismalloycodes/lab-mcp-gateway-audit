# `lab-mcp-gateway-audit`

![License](https://img.shields.io/github/license/chrismalloycodes/lab-mcp-gateway-audit)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933)
![Docker](https://img.shields.io/badge/Docker-127.0.0.1%20only-2496ED)
![Tests](https://img.shields.io/badge/tests-make_test-success)
![Educational Lab](https://img.shields.io/badge/purpose-educational-orange)

Local-first simulation repository for the **2026-12-25 MCP Gateway AuthZ & Tool-Hash Pinning Audit Playbook**, built around the fictional Series B client **Green Monkey Town**.

> **Purpose & Safety Notice**
>
> This repository is an **educational and portfolio simulation** built to demonstrate how the *MCP Gateway AuthZ & Tool-Hash Pinning Audit Playbook (2026-12-25)* is executed end-to-end against realistic enterprise configurations.
>
> - **No vulnerable services are deployed live.** All mock MCP servers (Python and Node.js), OAuth 2.1/DCR brokers, and gateway simulations run strictly locally (in-process or bound exclusively to `127.0.0.1`, whether executed natively or via `docker-compose.yml`).
> - **No real data or real credentials are used.** Every tenant, JWT signing key, user identity, Jira/Confluence ticket, MongoDB record, API key, and PAT belonging to the fictional **Green Monkey Town** environment is 100% fabricated and marked with non-functional prefixes (e.g., `FAKE_PAT_DO_NOT_USE_...`).
> - **No weaponized third-party exploits are included.** Version/CVE findings (IBM ContextForge, `doobidoo/mcp-memory-service`, `mcp-atlassian`, MongoDB MCP, Agent Mesh) are modeled via version-inventory fixtures and behavioral mock simulations of the underlying flaws.
> - **Read-only audit posture.** The diagnostic CLI (`mcp-audit`) inspects manifests, configs, and schemas without modifying targets or printing raw secret values.

---

## Quickstart (Non-Docker Default — Zero External Python Deps Needed)

Requires Python 3.11+ (core tools run purely on stdlib!) and Node.js 20+ for the `@greenmonkeytown/mcp-mock` `npx` server.

```bash
# Run a 60-second Loom case (a, b, c, d, e, or f)
make reset  CASE=c      # Prepare clean vulnerable .workspace/c sandbox
make demo   CASE=c      # 0–15s: Show flaw + scanner finding
make fix    CASE=c      # 15–35s: Apply fix + show colored diff
make verify CASE=c      # 35–55s: Prove exploit blocked + 0 findings

# Verify all 6 labs end-to-end
make all

# Run the mini mcpvenom-style probe scorecard (0% -> 100% blocked)
make probe

# Generate Section 4 Executive Reports (Markdown default, optional HTML)
make report                  # engagement/deliverables/sample-executive-report.md
make report FORMAT=html      # engagement/deliverables/sample-executive-report.html

# Full Day 1-14 Green Monkey Town walkthrough
make engagement-demo

# Run tooling unit tests + Node.js npx mock self-test
make test
```

## Optional Docker Mode (`127.0.0.1`-Only)

All published ports in `docker-compose.yml` bind exclusively to `127.0.0.1` (`18001`–`18102`, plus Node mock on `18003`).

```bash
make docker-up
make demo   CASE=b MODE=docker
make verify CASE=b MODE=docker
make demo   CASE=c MODE=docker
make verify CASE=c MODE=docker
make docker-down
```

## Polyglot Runner Surface (`uvx` + `npx`)

- **Python / `uvx`:** Primary runtime and diagnostic CLI suite (`mcp-audit`, `mcp-pin`, `mcp-remediate`, `mcp-probe`, `mcp-report`, `lab`). Area D models unpinned `uvx` invocations vs pinned `uvx --locked <pkg>==<ver>`.
- **Node.js / `npx`:** `mocks/node_mcp_server/` (`@greenmonkeytown/mcp-mock`) provides a zero-dependency MCP JSON-RPC mock server with benign vs poisoned rug-pull schemas and `package-lock.json`.

## Six Flagship Labs (60-Second Loom Ready)

| Case | Check Area | Highlights |
| :--- | :--- | :--- |
| **`a`** | Version & CVE Exposure Baseline | ContextForge (`CVE-2026-133123`/`128880`), `mcp-memory-service` (`CVE-2026-157275`), `mcp-atlassian` (35 CVEs), MongoDB MCP (`CVE-2026-159017`), Agent Mesh (`CVE-2026-158227`), shadow server |
| **`b`** | Multi-Tenant & Cross-Tenant AuthZ | Cross-tenant pivot (`tenant-alpha` → `tenant-beta`), HTTP-path-only `delete_issue` bypass, Agent Mesh allow-list bypass, wildcard `aud`/scopes |
| **`c`** | OAuth DCR Hardening | Unset `MCP_DCR_REGISTRATION_KEY`, open `/register`, wildcard `redirect_uris`, unverified client metadata |
| **`d`** | Runner & Supply-Chain Integrity | Visual **Corelight 15-dependency-set drift** across 5 weeks (`uvx` & `npx`), `:latest` tags, runtime installs, unvetted registries |
| **`e`** | Tool-Schema Hash Pinning & Rug-Pull | Visual side-by-side **Turn 1 → Turn 2 rug-pull diff**, canonical SHA-256 `mcp-lock.json`, CI diffing, `mcpvenom` guardrails |
| **`f`** | Credential Scoping & Audit Logging | Redacted plaintext fake secrets, shared admin PAT → per-tool read-only 15m TTL tokens, complete 6-field JSON audit log |

## Tooling Overview

- `python3 -m tooling.mcp_audit.cli scan <path> [--format text|json|md] [--fail-on high]`
- `python3 -m tooling.mcp_pin.cli lock|verify|diff|demo-rugpull`
- `python3 -m tooling.mcp_remediate.cli apply --case <a..f> [--dry-run|--write]`
- `python3 -m tooling.mcp_probe.cli run --target vulnerable|fixed|both [--min-blocked 100]`
- `python3 -m tooling.mcp_report.cli demo [--format md|html]` (Markdown default; optional self-contained interactive HTML)

## Repository Map

- [`labs/`](labs/) — 6 identical `vulnerable/` + `fixed/` lab modules
- [`mocks/node_mcp_server/`](mocks/node_mcp_server/) — Node.js / `npx` MCP mock server
- [`tooling/`](tooling/) — Read-only scanner, hash pinner, remediator, probe harness, report generator, Loom runner
- [`engagement/`](engagement/) — Green Monkey Town Day 1–14 intake packet, deliverables, roadmap, sprint SOW, tracker CSV, sample CI gate
- [`tapes/`](tapes/) — Charm VHS `.tape` scripts (`make gifs` renders README GIFs)
- [`docs/`](docs/) — [PLAYBOOK_MATRIX.md](docs/PLAYBOOK_MATRIX.md), [LOOM_PLAYBOOK.md](docs/LOOM_PLAYBOOK.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [`SECURITY.md`](SECURITY.md) — Safe-use & synthetic-data policy
