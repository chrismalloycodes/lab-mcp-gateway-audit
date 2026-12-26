"""Hardened mock OAuth Dynamic Client Registration (DCR) broker (Check Area C)."""
from __future__ import annotations

import hmac
import os
import secrets
from typing import Any

DEFAULT_FAKE_KEY = "FAKE_DCR_KEY_DO_NOT_USE_GMT_2026"
ALLOWED_REDIRECT_URIS = {
    "https://console.greenmonkeytown.invalid/oauth/callback",
    "http://127.0.0.1:18102/callback",
}
PRE_APPROVED_NAMES = {"gmt-console", "gmt-cli-local"}


def handle_register(payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    expected_key = os.environ.get("MCP_DCR_REGISTRATION_KEY") or DEFAULT_FAKE_KEY
    provided_key = headers.get("x-dcr-registration-key", "")

    if not provided_key or not hmac.compare_digest(provided_key, expected_key):
        return 401, {"error": "unauthorized: valid MCP_DCR_REGISTRATION_KEY required"}

    client_name = payload.get("client_name", "")
    if client_name not in PRE_APPROVED_NAMES:
        return 403, {"error": f"unverified client metadata: '{client_name}' is not pre-approved"}

    redirects = payload.get("redirect_uris", [])
    if not redirects:
        return 400, {"error": "redirect_uris required"}
    for uri in redirects:
        if "*" in str(uri) or uri not in ALLOWED_REDIRECT_URIS:
            return 400, {"error": f"invalid redirect_uri '{uri}': exact allow-list match required"}

    return 201, {
        "client_id": f"gmt-{secrets.token_hex(4)}",
        "client_name": client_name,
        "redirect_uris": redirects,
        "registration_note": "Verified via MCP_DCR_REGISTRATION_KEY and exact redirect allow-list",
    }


try:
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse

    app = FastAPI(title="GMT Lab C - OAuth DCR (FIXED)")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "fixed", "dcr_key_set": "true"}

    @app.post("/register")
    async def register(request: Request) -> JSONResponse:
        body = await request.json()
        code, resp = handle_register(body, dict(request.headers))
        return JSONResponse(status_code=code, content=resp)
except ImportError:
    app = None
