"""
Standard-Sicherheits-Header fuer alle Antworten.

  • X-Content-Type-Options: nosniff   — kein MIME-Sniffing von Downloads
  • X-Frame-Options / frame-ancestors — kein Einbetten in fremde Seiten
    (SAMEORIGIN statt DENY: MSAL nutzt fuer stille Token-Erneuerung ein
    iframe auf die eigene Redirect-URI)
  • Referrer-Policy: same-origin     — Einladungs-/Download-Links mit Token
    landen nicht im Referer externer Seiten

HSTS setzt der TLS-terminierende Reverse-Proxy davor.
Reines ASGI, damit Streaming-Antworten nicht gepuffert werden.
"""
from __future__ import annotations

_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"SAMEORIGIN"),
    (b"referrer-policy", b"same-origin"),
    (b"content-security-policy", b"frame-ancestors 'self'"),
]


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(msg):
            if msg.get("type") == "http.response.start":
                headers = list(msg.get("headers") or [])
                present = {k.lower() for k, _ in headers}
                for k, v in _HEADERS:
                    if k not in present:
                        headers.append((k, v))
                msg = dict(msg)
                msg["headers"] = headers
            await send(msg)

        await self.app(scope, receive, send_with_headers)
