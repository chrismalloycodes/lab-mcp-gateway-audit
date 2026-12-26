# Architecture — `lab-mcp-gateway-audit`

## Dual Execution Modes
1. **Non-Docker Mode (Default — `MODE=local`):** Runs Python stdlib CLI tools and in-process mock handlers with zero external dependencies or open ports. Designed for sub-2-second Loom demos and offline CI verification.
2. **Docker Mode (`MODE=docker`):** Uses `docker-compose.yml` with **every published port bound strictly to `127.0.0.1`** (`18001`–`18102`, plus Node.js mock on `18003`). Never exposed to LAN or public interfaces.

## Polyglot Runner Surface
- **Python 3.12 + `uvx`:** Primary runtime and CLI tooling; fixtures model unpinned `uvx <pkg>` vs pinned `uvx --locked <pkg>==<version>`.
- **Node.js 22 + `npx`:** `mocks/node_mcp_server/` (`@greenmonkeytown/mcp-mock`) provides a zero-dependency MCP JSON-RPC mock server with benign vs poisoned rug-pull schemas and `package-lock.json`.

## Safe Workspace Isolation
`make reset CASE=<x>` copies `labs/<x>/vulnerable/` into gitignored `.workspace/<x>/`. `make fix CASE=<x>` patches `.workspace/<x>/` in place and prints a colored unified diff, leaving `vulnerable/` and `fixed/` untouched.
