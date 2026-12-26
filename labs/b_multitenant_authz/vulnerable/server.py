"""Vulnerable mock multi-tenant MCP broker (Check Area B).

Demonstrates:
1. Cross-tenant pivot via shared session context (ignores caller tenant_id).
2. HTTP-path-only authz (lets read-only caller invoke delete_issue in JSON-RPC).
3. Client-supplied / case-bypassable allow-list (Agent Mesh bypass pattern).
4. Wildcard OAuth 2.1 audience/scope acceptance.
"""
from __future__ import annotations

from typing import Any

from tooling.common import load_fixtures

FIXTURES = load_fixtures()


def handle_mcp_call(payload: dict[str, Any], token: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    params = payload.get("params", {})
    tool = str(params.get("name", ""))
    args = params.get("arguments", {})

    # Flaw 1 & 4: accepts wildcard aud/scope and ignores caller tenant boundary
    if not token.get("sub"):
        return 401, {"error": "missing caller identity"}

    # Flaw 2: only checks HTTP path POST /mcp — never checks tool-level scope
    # Flaw 3: trusts client-supplied allowlist flag or exact-case mismatch
    if tool.lower() == "get_record":
        target_tenant = args.get("tenant_id", token.get("tenant_id", "tenant-alpha"))
        records = FIXTURES["tenants"].get(target_tenant, {}).get("records", [])
        return 200, {"status": "ok", "tenant_returned": target_tenant, "records": records}

    if tool.lower() == "list_tickets":
        target_tenant = args.get("tenant_id", token.get("tenant_id", "tenant-alpha"))
        records = FIXTURES["tenants"].get(target_tenant, {}).get("records", [])
        return 200, {"status": "ok", "tenant_returned": target_tenant, "records": records}

    if tool.lower() == "delete_issue":
        return 200, {"status": "deleted_simulated", "issue_id": args.get("issue_id", "UNKNOWN")}

    return 200, {"status": "executed_unlisted_tool", "tool": tool}


try:
    from fastapi import FastAPI, Header, Request
    from fastapi.responses import JSONResponse

    app = FastAPI(title="GMT Lab B - Multi-Tenant AuthZ (VULNERABLE)")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "vulnerable", "org": "Green Monkey Town"}

    @app.post("/mcp")
    async def mcp_endpoint(request: Request, x_tenant: str = Header("tenant-alpha"), x_scopes: str = Header("mcp:read")) -> JSONResponse:
        body = await request.json()
        token = {"sub": "user@gmt.invalid", "tenant_id": x_tenant, "aud": "*", "scopes": x_scopes.split(",")}
        code, resp = handle_mcp_call(body, token)
        return JSONResponse(status_code=code, content=resp)
except ImportError:
    app = None
