"""
Begrenzt die Groesse von Request-Bodies, bevor FastAPI sie parst.

FastAPI liest Formular-/Datei-Bodies ein (und spoolt sie auf die Platte),
bevor Auth-Dependencies laufen. Ohne Limit koennte jeder anonyme Aufrufer
beliebig grosse Bodies an /admin/api/upload* oder die Agent-Endpoints
schicken.

  • Agent-/Kiosk-/oeffentliche Endpoints: 2 MB (Callback: 8 MB)
  • /admin/*: ohne gueltige Session bzw. API-Token 1 MB, mit Anmeldung
    unbegrenzt (Uploads pruefen max_upload_mb selbst)

Reines ASGI (kein BaseHTTPMiddleware), damit der Body nicht gepuffert wird.
"""
from __future__ import annotations

import logging

from starlette.requests import Request
from starlette.responses import JSONResponse

logger = logging.getLogger(__name__)

PUBLIC_LIMIT = 2 * 1024 * 1024
CALLBACK_LIMIT = 8 * 1024 * 1024
ADMIN_ANON_LIMIT = 1 * 1024 * 1024

_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class _TooLarge(Exception):
    pass


def _base_limit(path: str) -> int | None:
    if path.startswith("/admin"):
        return ADMIN_ANON_LIMIT
    if path.startswith("/api/v1/callback/"):
        return CALLBACK_LIMIT
    return PUBLIC_LIMIT


async def _admin_authenticated(scope) -> bool:
    import admin_auth
    req = Request(scope)
    auth = req.headers.get("authorization", "")
    try:
        if auth.lower().startswith("bearer "):
            row, _scope = await admin_auth.authenticate_bearer(auth[7:].strip())
            return bool(row)
        tok = req.cookies.get(admin_auth.SESSION_COOKIE)
        if tok:
            return bool(await admin_auth.get_session_user(tok))
    except Exception:
        logger.exception("body_limit: Auth-Pruefung fehlgeschlagen")
    return False


async def _reject(scope, receive, send, limit: int):
    resp = JSONResponse(
        {"detail": f"Anfrage zu gross (max. {limit // (1024 * 1024)} MB)"},
        status_code=413,
    )
    await resp(scope, receive, send)


class BodyLimitMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") not in _BODY_METHODS:
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        limit = _base_limit(path)

        declared = None
        for k, v in scope.get("headers") or []:
            if k == b"content-length":
                try:
                    declared = int(v)
                except ValueError:
                    declared = None
                break

        # Admin mit Anmeldung: kein Limit hier. Nur pruefen, wenn der Body
        # das anonyme Limit ueberschreiten koennte (spart den DB-Zugriff).
        if path.startswith("/admin") and (declared is None or declared > limit):
            if await _admin_authenticated(scope):
                limit = None

        if limit is None:
            await self.app(scope, receive, send)
            return

        if declared is not None and declared > limit:
            await _reject(scope, receive, send, limit)
            return

        received = 0
        started = False

        async def limited_receive():
            nonlocal received
            msg = await receive()
            if msg.get("type") == "http.request":
                received += len(msg.get("body") or b"")
                if received > limit:
                    raise _TooLarge()
            return msg

        async def tracking_send(msg):
            nonlocal started
            if msg.get("type") == "http.response.start":
                started = True
            await send(msg)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _TooLarge:
            if not started:
                await _reject(scope, receive, send, limit)
