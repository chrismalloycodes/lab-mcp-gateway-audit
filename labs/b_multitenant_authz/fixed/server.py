"""Hardened mock multi-tenant MCP broker (Check Area B)."""
from __future__ import annotations

from typing import Any

from tooling.common import load_fixtures

FIXTURES = load_fixtures()
EXPECTED_AUD = "https://mcp.greenmonkeytown.internal/broker"
TOOL_SCOPES = {
    "list_tickets": "tickets:read",
    "get_record": "records:read",
    "delete_issue": "tickets:admin",
}


def handle_mcp_call(payload: dict[str, Any], token: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    if not token.get("sub"):
        return 401, {"error": "missing caller identity"}

    # Fix 4: strict OAuth 2.1 audience binding (reject wildcard/cross-server aud)
    if token.get("aud") != EXPECTED_AUD:
        return 403, {"error": "invalid audience claim (expected broker-specific aud)"}

    scopes = set(token.get("scopes", []))
    if "*" in scopes:
        return 403, {"error": "wildcard scopes are rejected"}

    params = payload.get("params", {})
    # Fix 3: canonicalize tool name & enforce server-side deny-by-default allow-list
    raw_tool = str(params.get("name", ""))
    canonical_tool = raw_tool.strip().lower().replace("-", "_")
    if canonical_tool not in TOOL_SCOPES:
        return 403, {"error": f"tool '{raw_tool}' denied by server-side allow-list"}

    # Fix 2: JSON-RPC tool-level scope enforcement
    required_scope = TOOL_SCOPES[canonical_tool]
    if required_scope not in scopes:
        return 403, {"error": f"missing required scope '{required_scope}' for tool '{canonical_tool}'"}

    # Fix 1: per-call tenant claim isolation
    caller_tenant = token.get("tenant_id")
    args = params.get("arguments", {})
    requested_tenant = args.get("tenant_id", caller_tenant)
    if not caller_tenant or requested_tenant != caller_tenant:
        return 403, {"error": "cross-tenant access denied"}

    if canonical_tool in ("get_record", "list_tickets"):
        records = FIXTURES["tenants"].get(caller_tenant, {}).get("records", [])
        return 200, {"status": "ok", "tenant_returned": caller_tenant, "records": records}

    if canonical_tool == "delete_issue":
        return 200, {"status": "deleted_simulated", "issue_id": args.get("issue_id", "UNKNOWN")}

    return 403, {"error": "denied"}


try:
    from fastapi import FastAPI, Header, Request
    from fastapi.responses import JSONResponse

    app = FastAPI(title="GMT Lab B - Multi-Tenant AuthZ (FIXED)")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "fixed", "org": "Green Monkey Town"}

    @app.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        x_tenant: str = Header("tenant-alpha"),
        x_aud: str = Header(EXPECTED_AUD),
        x_scopes: str = Header("tickets:read,records:read"),
    ) -> JSONResponse:
        body = await request.json()
        token = {"sub": "user@gmt.invalid", "tenant_id": x_tenant, "aud": x_aud, "scopes": x_scopes.split(",")}
        code, resp = handle_mcp_call(body, token)
        return JSONResponse(status_code=code, content=resp)
except ImportError:
    app = None
