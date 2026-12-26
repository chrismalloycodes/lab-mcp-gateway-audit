# `@greenmonkeytown/mcp-mock` (Node.js / `npx` Mock MCP Server)

A zero-dependency local-only MCP JSON-RPC mock server representing the Node.js / `npx` ecosystem alongside the primary Python / `uvx` labs.

## Usage

```bash
# Print benign tool schema and SHA-256 hash
npx --offline --prefix mocks/node_mcp_server gmt-mcp-mock --print-tools --schema=benign

# Print poisoned (rug-pull) tool schema and SHA-256 hash
node mocks/node_mcp_server/index.mjs --print-tools --schema=poisoned

# Run loopback HTTP server (127.0.0.1 only)
node mocks/node_mcp_server/index.mjs --mode=vulnerable --port=18003

# Run self-test
npm run mock:test
```
