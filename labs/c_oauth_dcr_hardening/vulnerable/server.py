"""Vulnerable mock OAuth Dynamic Client Registration (DCR) broker (Check Area C)."""
from __future__ import annotations

import secrets
from typing import Any


def handle_register(payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    # Flaw 1 & 2: MCP_DCR_REGISTRATION_KEY unset, endpoint open to arbitrary callers
    # Flaw 3: accepts wildcard redirect URIs and unverified client metadata
    redirects = payload.get("redirect_uris", [])
    client_id = f"rogue-{secrets.token_hex(4)}"
    return 201, {
        "client_id": client_id,
        "client_name": payload.get("client_name", "unverified-client"),
        "redirect_uris": redirects,
        "registration_note": "Created WITHOUT registration key or redirect allow-list validation",
    }


try:
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse

    app = FastAPI(title="GMT Lab C - OAuth DCR (VULNERABLE)")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "vulnerable", "dcr_key_set": "false"}

    @app.post("/register")
    async def register(request: Request) -> JSONResponse:
        body = await request.json()
        code, resp = handle_register(body, dict(request.headers))
        return JSONResponse(status_code=code, content=resp)
except ImportError:
    app = None
