"""
Admin-Oberfläche: /admin
Session-Cookie-Auth mit lokaler User-DB + optionalem Microsoft-Entra-SSO.
CSRF-Schutz via Middleware (X-Requested-With) bleibt aktiv.
"""
import asyncio
import base64
import html
import io
import json
import logging
import os
import re
import secrets
import sqlite3
import zipfile
from datetime import datetime, timezone
from typing import Optional
from fastapi import (
    APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile,
)
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, FileResponse
from pydantic import BaseModel, Field, field_validator, model_validator

import httpx
from PIL import Image, UnidentifiedImageError
from PIL.Image import DecompressionBombError

import admin_auth
import database
import file_uploads
import inventory_scan
import plugin_hosts
import winget_catalog
import winget_enrichment
import winget_scanner
import winupdate_sync
from winget_catalog import is_os_managed
from config import (
    RUNTIME_KEYS,
    get_settings,
    runtime_int,
    runtime_value,
    validate_runtime_value,
)
from rmm import RMMPermissionError, get_rmm_client

router = APIRouter()
logger = logging.getLogger("softshelf.admin")

# Strong references für fire-and-forget Background-Tasks (Python GC sammelt
# sonst möglicherweise laufende Tasks ein, siehe Python docs zu asyncio.create_task)
_bg_tasks: set[asyncio.Task] = set()


def _spawn_bg(coro) -> asyncio.Task:
    t = asyncio.create_task(coro)
    _bg_tasks.add(t)
    t.add_done_callback(_bg_tasks.discard)
    return t

_TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "..", "templates", "admin.html")
_HELP_PATH = os.path.join(os.path.dirname(__file__), "..", "templates", "admin_help.html")
_LOGIN_PATH = os.path.join(os.path.dirname(__file__), "..", "templates", "admin_login.html")
_INVITE_PATH = os.path.join(os.path.dirname(__file__), "..", "templates", "admin_invite.html")

_PKG_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-_.]{0,99}$")
_AGENT_ID_RE = re.compile(r"^[a-zA-Z0-9\-]{8,64}$")
_TEXT_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,80}$")
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._\-@]{2,80}$")
# winget PackageIdentifier (z. B. 'Mozilla.Firefox', 'Microsoft.VisualStudioCode')
_WINGET_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-+]{0,199}$")
# Versions-Label: alphanumerisch, Punkt, Bindestrich, Unterstrich
_VERSION_LABEL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-]{0,49}$")
# Plugin-Folder/-Filename-Stem — landet als $pluginFolder direkt in PowerShell
# Path-Construct, deshalb hart restriktiv (keine Backslash, keine Slash, kein
# Dollar, keine Anfuehrungszeichen).
_PLUGIN_FOLDER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-+ ]{0,79}$")
# Reject anything with control chars, NUL, newlines — for free-text fields
# die in Shell-/PowerShell-Commands oder JS-Strings landen
_NO_CTRL_RE = re.compile(r"^[^\x00-\x1f\x7f]*$")


def _check_no_ctrl(value: str, field: str) -> str:
    if not _NO_CTRL_RE.fullmatch(value):
        raise ValueError(f"{field} enthält Steuerzeichen oder Zeilenumbrüche")
    return value


def _validate_version_label(label: str) -> str:
    label = label.strip()
    if not label:
        return label
    if not _VERSION_LABEL_RE.fullmatch(label):
        raise HTTPException(
            status_code=400,
            detail="Version-Label darf nur Buchstaben, Zahlen, Punkt, Bindestrich, Unterstrich enthalten (max 50)",
        )
    return label


def _label_from_msi(meta: dict) -> str | None:
    """ProductVersion aus MSI-Metadaten in ein gueltiges Version-Label umwandeln.
    Gibt None zurueck wenn keine brauchbare Version vorhanden ist."""
    if not meta:
        return None
    raw = (meta.get("ProductVersion") or "").strip()
    if not raw:
        return None
    cand = raw.replace(" ", "_")[:50]
    if _VERSION_LABEL_RE.fullmatch(cand):
        return cand
    return None


def _validate_entry_point(ep: str) -> str:
    ep = ep.strip().replace("\\", "/")
    if not ep:
        return ep
    if not _NO_CTRL_RE.fullmatch(ep):
        raise HTTPException(status_code=400, detail="Entry-Point enthält Steuerzeichen")
    if ".." in ep.split("/"):
        raise HTTPException(status_code=400, detail="Entry-Point enthält ..")
    if ep.startswith("/"):
        raise HTTPException(status_code=400, detail="Entry-Point darf nicht mit / beginnen")
    return ep


def _validate_install_args(args: str) -> str:
    args = args.strip()
    if not args:
        return args
    if not _NO_CTRL_RE.fullmatch(args):
        raise HTTPException(status_code=400, detail="Install-Args enthalten Steuerzeichen")
    return args


def _validate_uninstall_cmd(cmd: str) -> str:
    cmd = cmd.strip()
    if not cmd:
        return cmd
    if not _NO_CTRL_RE.fullmatch(cmd):
        raise HTTPException(status_code=400, detail="Uninstall-Command enthält Steuerzeichen")
    return cmd


_MSIPERUSER_RE = re.compile(r"MSIINSTALLPERUSER\s*=\s*1")


def _check_peruser_install_consistency(install_args: str, run_as_user: int) -> None:
    """MSIINSTALLPERUSER=1 ist ein Per-User-MSI-Install. Als SYSTEM
    (run_as_user=0) bricht der MSI hart mit Exit 1603 ab ('Installing per
    user SYSTEM is not allowed'). Frueh blocken statt den Fehler erst Stunden
    spaeter auf dem Agent zu sehen."""
    if not install_args:
        return
    if _MSIPERUSER_RE.search(install_args) and not run_as_user:
        raise HTTPException(
            status_code=400,
            detail=(
                "MSIINSTALLPERUSER=1 ist ein Per-User-Install und scheitert als "
                "SYSTEM mit Exit 1603. Entweder 'Als angemeldeter Benutzer "
                "ausführen' aktivieren, oder MSIINSTALLPERUSER=1 entfernen für "
                "einen Per-Machine-Install."
            ),
        )


# RBAC: path-prefixes die nur Admins bearbeiten duerfen (POST/PATCH/DELETE).
# Alle anderen POST/PATCH/DELETE sind fuer operator+admin. GET ueberall fuer
# viewer+operator+admin. Viewer hat sonst nix — kein Dispatch, kein Edit.
_ADMIN_ONLY_PATHS = (
    "/admin/api/settings",
    "/admin/api/users",
    "/admin/api/invitations",
    "/admin/api/enable",            # Whitelist add/PATCH
    "/admin/api/disable",
    "/admin/api/upload",
    "/admin/api/build",
    "/admin/api/builds",
    "/admin/api/branding",
    "/admin/api/icon",
    "/admin/api/winget/activate",
    "/admin/api/winget/bulk-activate",
    "/admin/api/winget/",            # catches /{name}/scope, /version-pin, etc
    "/admin/api/packages/",          # catches /required, /staged, /notes
    "/admin/api/profiles",           # Profile-Edit + Create + Delete
    "/admin/api/rescan-secret",
    "/admin/api/scheduled",          # Maintenance-Windows: create + delete admin only
    # Workflows enthalten PowerShell-Skripte, die als SYSTEM laufen, und
    # koennen im Kiosk freigegeben werden — Anlegen/Aendern nur admin.
    "/admin/api/workflows",
    "/admin/api/health/probe-build",  # stoesst einen EXE-Build an
    # Agents: Ring-Mutation + Ban/Unban + Delete sind admin-only.
    # Dispatch (install/uninstall/update-all/ack-error) bleibt operator OK.
    "/admin/api/agents/",
)

# Lesende Routen, die trotzdem nur admin darf (Routen-Vorlagen)
_ADMIN_ONLY_GET_ROUTES = frozenset({
    "/admin/api/packages/{name}/download",
    "/admin/api/packages/{name}/versions/{version_id}/download",
})

# Rolle 'messages' (v2.11): nur Mitteilungen + Zielgruppen, sonst nichts —
# auch kein Lesen. Wird vor dem pauschalen GET-Freibrief geprueft.
_MESSAGES_ROLE_PREFIXES = ("/admin/api/messages", "/admin/api/target-groups")
_MESSAGES_ROLE_GET = ("/admin/api/whoami", "/admin/api/help")
_MESSAGES_ROLE_POST = ("/admin/api/users/me/change-password",)


def _messages_role_allowed(method: str, path: str) -> bool:
    if any(path == p or path.startswith(p + "/") for p in _MESSAGES_ROLE_PREFIXES):
        return True
    if method in ("GET", "HEAD") and path in _MESSAGES_ROLE_GET:
        return True
    return method == "POST" and path in _MESSAGES_ROLE_POST


# Exception-Suffixes: wenn POST/PATCH/DELETE auf admin-only path liegt aber
# mit diesem Suffix endet, bleibt es operator-zugaenglich (Dispatch-Aktionen).
_ADMIN_ONLY_EXCEPTIONS = (
    "/push-update",
    "/update-all",
    "/rollouts",
    "/apply",                        # profile apply
    "/ack-error",                    # error acknowledgement
    "/install",                      # wird mit /install/{pkg} gematched
    "/uninstall",
    "/install-bulk",
    "/rescan",
    "/winget-uninstall",
)


async def _require_admin(request: Request) -> dict:
    """
    Auth-Dependency: prueft Session-Cookie ODER Bearer-API-Token, dann RBAC.

    Auth-Quellen (Reihenfolge):
      1. Authorization: Bearer <token>  — admin_api_tokens, Hash-Lookup,
         Scope (read|full). read = nur GET, full = alles wie Session.
      2. Session-Cookie                  — klassische Browser-Session.

    Rollen:
      admin    — alles
      operator — dispatch (install/uninstall/push/bulk), ack errors, ring setzen;
                 KEIN whitelist-edit, KEINE users/settings/build
      viewer   — nur GETs, keine state-changing operations
      messages — nur Mitteilungen + Zielgruppen (lesen + schreiben), sonst nichts

    RBAC wird hier zentral gecheckt anhand method + path.
    """
    user = None
    api_scope: str | None = None
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        raw = auth_header[7:].strip()
        tok_row, scope = await admin_auth.authenticate_bearer(raw)
        if tok_row:
            user = tok_row  # contains username/display_name/role via JOIN
            api_scope = scope
            request.state.api_token_id = tok_row.get("id")
        else:
            # Ungueltiger Bearer: nicht still aufs Cookie zurueckfallen — die
            # CSRF-Middleware laesst Bearer-Requests ohne Pruefung durch.
            raise HTTPException(status_code=401, detail="API-Token ungueltig")

    if not user:
        session_token = request.cookies.get(admin_auth.SESSION_COOKIE)
        user = await admin_auth.get_session_user(session_token)

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Nicht angemeldet",
            headers={"X-Auth-Required": "session"},
        )
    role = user.get("role") or "admin"
    method = request.method.upper()
    path = request.url.path
    # Fuer das Audit-Log: wer hat gehandelt (Benutzer, ggf. per API-Token)
    request.state.admin_actor = (
        (user.get("username") or "?")
        + (f" (token {request.state.api_token_id})" if api_scope else "")
    )

    # API-Token Scope read = nur GETs (inkl. HEAD/OPTIONS — read-safe).
    if api_scope == "read" and method not in ("GET", "HEAD", "OPTIONS"):
        raise HTTPException(
            status_code=403,
            detail="Read-Only API-Token darf nur GET-Anfragen ausfuehren.",
        )

    # API-Token-Endpoints selbst sind NIE via API-Token erreichbar — sonst koennte
    # ein full-Token sich selbst weitere Tokens anlegen / rotieren.
    if api_scope is not None and (
        path == "/admin/api/admin-tokens"
        or path.startswith("/admin/api/admin-tokens/")
    ):
        raise HTTPException(
            status_code=403,
            detail="Token-Verwaltung nur per Browser-Session.",
        )

    if role == "messages":
        if _messages_role_allowed(method, path):
            return user
        raise HTTPException(
            status_code=403,
            detail="Die Rolle Mitteilungen hat nur Zugriff auf Mitteilungen und Zielgruppen.",
        )

    # Paket-Dateien (Installer mit evtl. eingebetteten Lizenzschluesseln)
    # nur fuer admin, auch lesend.
    if method == "GET" and role != "admin":
        tmpl = getattr(request.scope.get("route"), "path", None) or path
        if tmpl in _ADMIN_ONLY_GET_ROUTES:
            raise HTTPException(
                status_code=403,
                detail=f"Download nur fuer admin-Rolle. Deine Rolle: {role}.",
            )

    # GETs ueberall frei fuer alle Rollen
    if method == "GET":
        return user

    # Das eigene Passwort aendern darf jede Rolle, auch viewer (nur per
    # Browser-Session; der Endpoint prueft das alte Passwort selbst).
    if method == "POST" and path in _MESSAGES_ROLE_POST and api_scope is None:
        return user

    # Viewer: keine state-changing Aktionen
    if role == "viewer":
        raise HTTPException(
            status_code=403,
            detail="Viewer-Rolle hat nur Lesezugriff.",
        )

    # Admin-only Pfade mit Exception-Liste fuer Operator-Dispatch-Aktionen.
    if role != "admin" and any(path.startswith(p) for p in _ADMIN_ONLY_PATHS):
        # /admin/api/agents/{id}/install/{pkg} — endet auf /install/... nicht /install
        # Also: prüfe ob irgendein Exception-Suffix im Pfad vorkommt nach dem
        # Prefix-Match. Wir nutzen "endswith ODER enthaelt /suffix/"
        # (z.B. /install/PAKET), beides als Operator-Aktion zulaessig.
        # Gegen die Routen-Vorlage pruefen, nicht den konkreten Pfad: sonst
        # wuerde ein Paket namens "install" (PATCH /admin/api/enable/install)
        # als Operator-Aktion durchgehen.
        route = request.scope.get("route")
        tmpl = getattr(route, "path", None) or path
        for suffix in _ADMIN_ONLY_EXCEPTIONS:
            if tmpl.endswith(suffix) or (suffix + "/") in tmpl:
                return user
        raise HTTPException(
            status_code=403,
            detail=(
                f"Aktion nur fuer admin-Rolle. Deine Rolle: {role}. "
                f"Bitte einen Admin um Durchfuehrung."
            ),
        )

    return user


def _is_admin_browser_session(request: Request, user: dict) -> bool:
    """True wenn admin-Rolle UND Browser-Session (kein API-Token).

    Fuer Endpoints die Klartext-Secrets liefern: der pauschale GET-Freibrief
    in _require_admin gilt dort nicht — viewer-Rollen und read-scope-Tokens
    duerfen keine Secrets sehen (ein geleaktes read-Token waere sonst voller
    Tactical-SYSTEM-Zugriff).
    """
    return (
        (user.get("role") or "admin") == "admin"
        and getattr(request.state, "api_token_id", None) is None
    )


async def _portal_title_html() -> str:
    """
    Liest den admin_portal_title aus den Runtime-Settings und HTML-escaped ihn.
    Wird in admin.html und admin_login.html als {{ADMIN_PORTAL_TITLE}}
    ersetzt. Doppelte Sicherheit: der Settings-Validator verbietet bereits
    HTML-Sonderzeichen, aber wir escapen trotzdem (defense in depth).
    """
    raw = await runtime_value("admin_portal_title") or "Softshelf"
    return html.escape(raw, quote=True)


@router.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request):
    """Liefert die Admin-SPA. Bei fehlender Session → Redirect zum Login."""
    token = request.cookies.get(admin_auth.SESSION_COOKIE)
    user = await admin_auth.get_session_user(token)
    if not user:
        return RedirectResponse(url="/admin/login", status_code=302)
    with open(_TEMPLATE_PATH, encoding="utf-8") as f:
        page = f.read()
    page = page.replace("{{ADMIN_PORTAL_TITLE}}", await _portal_title_html())
    return HTMLResponse(page)


@router.get("/admin/api/help", response_class=HTMLResponse)
async def admin_help(request: Request, user: dict = Depends(_require_admin)):
    """HTML-Fragment mit der Admin-Dokumentation. Wird vom Hilfe-Tab lazy geladen.

    Ersetzt {{SF_*}}-Platzhalter durch die aktuellen Runtime-Werte (Proxy-URL,
    Registration-Secret, Setup-EXE-URL, Slug). Damit sind die PowerShell-
    Deployment-Snippets im Hilfe-Tab direkt copy-paste-faehig fuer die
    konkrete Installation. Endpoint ist admin-only — das Secret bleibt also
    in der Session des angemeldeten Admins.
    """
    with open(_HELP_PATH, encoding="utf-8") as f:
        page = f.read()

    proxy_url = (await runtime_value("proxy_public_url") or "").rstrip("/")
    # Secret nur fuer Admin-Browser-Sessions einbetten — viewer-Rollen und
    # API-Tokens bekommen die Hilfe mit maskiertem Platzhalter.
    if _is_admin_browser_session(request, user):
        secret = await runtime_value("registration_secret") or ""
    else:
        secret = "<nur fuer Admins sichtbar>"
    slug      = await runtime_value("product_slug") or "Softshelf"
    brand     = await runtime_value("admin_portal_title") or "Softshelf"
    setup_url = f"{proxy_url}/download/{slug}-setup.exe" if proxy_url else ""

    page = page.replace("{{SF_PROXY_URL}}",     html.escape(proxy_url, quote=True))
    page = page.replace("{{SF_REG_SECRET}}",    html.escape(secret,    quote=True))
    page = page.replace("{{SF_SETUP_EXE_URL}}", html.escape(setup_url, quote=True))
    page = page.replace("{{SF_SLUG}}",          html.escape(slug,      quote=True))
    page = page.replace("{{SF_BRAND}}",         html.escape(brand,     quote=True))
    # Version im Kopf der Hilfe: die laufende, nicht eine von Hand gepflegte
    from main import VERSION as _backend_version  # type: ignore
    page = page.replace("{{SF_VERSION}}",       html.escape(_backend_version, quote=True))
    return page


# ── Login / Logout / Whoami ───────────────────────────────────────────────────

def _is_https_request(request: Request | None) -> bool:
    """True wenn der Original-Request über HTTPS kam (direkt oder via Reverse-Proxy)."""
    if not request:
        return False
    if request.url.scheme == "https":
        return True
    # Hinter Reverse-Proxy: X-Forwarded-Proto
    fwd_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return fwd_proto == "https"


def _set_session_cookie(response, token: str, expires_at: datetime, request: Request | None = None):
    max_age = max(0, int((expires_at - datetime.now(timezone.utc)).total_seconds()))
    response.set_cookie(
        key=admin_auth.SESSION_COOKIE,
        value=token,
        max_age=max_age,
        httponly=True,
        samesite="strict",
        secure=_is_https_request(request),
        path="/admin",
    )


@router.get("/admin/login", response_class=HTMLResponse)
async def login_page():
    from config import get_settings, azure_sso_active
    with open(_LOGIN_PATH, encoding="utf-8") as f:
        page = f.read()
    s = get_settings()
    sso_on = azure_sso_active()
    page = page.replace("{{SSO_ENABLED}}", "true" if sso_on else "false")
    page = page.replace("{{AZURE_TENANT}}", s.graph_tenant_id if sso_on else "")
    page = page.replace("{{AZURE_CLIENT_ID}}", s.graph_client_id if sso_on else "")
    page = page.replace("{{ADMIN_PORTAL_TITLE}}", await _portal_title_html())
    return HTMLResponse(page)


@router.get("/admin/msal-browser.min.js")
async def msal_browser_js():
    """Vendored MSAL.js (self-contained, same-origin — kein CDN/CSP-Risiko)."""
    path = os.path.join(os.path.dirname(__file__), "..", "templates", "msal-browser.min.js")
    return FileResponse(path, media_type="application/javascript")


@router.post("/admin/login")
async def do_login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    from config import azure_sso_active
    if azure_sso_active():
        return JSONResponse(
            {"ok": False, "error": "Passwort-Login ist deaktiviert (SSO aktiv). "
                                   "Bitte 'Mit Microsoft anmelden' verwenden."},
            status_code=403,
        )
    user = await admin_auth.authenticate_local(username.strip(), password)
    if not user:
        return JSONResponse(
            {"ok": False, "error": "Benutzername oder Passwort falsch."},
            status_code=401,
        )
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    token, expires = await admin_auth.create_session(user["id"], ip, ua)
    response = JSONResponse({"ok": True, "redirect": "/admin"})
    _set_session_cookie(response, token, expires, request)
    return response


# ── Entra SSO (MSAL-Popup-Flow) ───────────────────────────────────────────────

@router.get("/api/auth/status")
async def auth_status(request: Request):
    """Status fuer das Login-Frontend (MSAL-Init). Keine Auth noetig."""
    from config import get_settings, azure_sso_active
    s = get_settings()
    sso = azure_sso_active()
    authenticated = False
    user_name = None
    tok = request.cookies.get(admin_auth.SESSION_COOKIE)
    if tok:
        sess = await admin_auth.get_session_user(tok)
        if sess:
            authenticated = True
            user_name = sess.get("display_name") or sess.get("username")
    return JSONResponse({
        "configured": sso,
        "sso": sso,
        "authenticated": authenticated,
        "user": user_name,
        "azure": {
            "client_id": s.graph_client_id if sso else "",
            "tenant": s.graph_tenant_id if sso else "",
        },
    })


class AzureVerifyBody(BaseModel):
    token: str


@router.post("/api/auth/azure/verify")
async def azure_verify(request: Request, body: AzureVerifyBody):
    """MSAL-id_token validieren (JWKS), User provisionieren/mappen, Session setzen."""
    from config import azure_sso_active
    if not azure_sso_active():
        return JSONResponse({"ok": False, "error": "SSO nicht aktiv"}, status_code=400)
    try:
        # Blockierender JWKS-Abruf -> Thread, nicht im Event-Loop
        claims = await asyncio.to_thread(admin_auth.verify_azure_id_token, body.token)
    except Exception as e:
        logger.warning("Azure id_token-Verify abgelehnt: %s", e)
        return JSONResponse({"ok": False, "error": "Token ungueltig"}, status_code=401)

    # Rollen-Gate: wenn GRAPH_REQUIRED_ROLE gesetzt ist, darf sich nur anmelden
    # wer diese App-Rolle im roles-Claim hat. Leer => kein Gate. Die Softshelf-
    # Rolle (admin/operator/viewer/messages) pflegt der Admin im Benutzer-Tab
    # (seit v2.11); neue SSO-User starten mit der Rolle messages.
    from config import get_settings
    required = (get_settings().graph_required_role or "").strip()
    if required:
        token_roles = [str(r).lower() for r in (claims.get("roles") or [])]
        if required.lower() not in token_roles:
            logger.warning("Azure-Login abgelehnt: App-Rolle '%s' fehlt (roles=%s)", required, token_roles)
            return JSONResponse(
                {"ok": False, "error": "Keine Berechtigung fuer diese Anwendung (App-Rolle fehlt)."},
                status_code=403,
            )

    user = await admin_auth.sso_login_or_provision(
        oid=claims["oid"],
        email=claims["email"],
        name=admin_auth.azure_display_name(claims),
        email_verified=claims["email_verified"],
        auto_create=True,
    )
    if not user:
        return JSONResponse(
            {"ok": False, "error": "Kein Zugriff (User inaktiv)"}, status_code=403
        )
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    tok, expires = await admin_auth.create_session(user["id"], ip, ua)
    response = JSONResponse({
        "ok": True, "redirect": "/admin",
        "user": user.get("display_name") or user.get("username"),
    })
    _set_session_cookie(response, tok, expires, request)
    return response


_INVITE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{32,80}$")


def _invite_error_page(title: str, body: str, portal_title: str) -> str:
    with open(_INVITE_PATH, encoding="utf-8") as f:
        page = f.read()
    inner = (
        f'<div class="geschlossen"><div class="schild-zu">'
        f'<div class="badge">Heute leider</div>'
        f'<h2>{html.escape(title)}</h2>'
        f'<p>{html.escape(body)}</p>'
        f'</div></div>'
    )
    page = page.replace("{{ADMIN_PORTAL_TITLE}}", portal_title)
    page = page.replace("{{BODY}}", inner)
    page = page.replace("{{SCRIPT}}", "")
    return page


@router.get("/invite/{token}", response_class=HTMLResponse)
async def invite_page(token: str, request: Request):
    portal_title = await _portal_title_html()
    if not _INVITE_TOKEN_RE.fullmatch(token):
        return HTMLResponse(_invite_error_page(
            "kennen wa nich",
            "Der Zettel sieht nich aus wie einer von Erna. Frag nochma nach bei dem, ders dir gegeben hat.",
            portal_title,
        ), status_code=400)
    inv = await database.get_invitation_by_token(token)
    if not inv:
        return HTMLResponse(_invite_error_page(
            "haben wa nich",
            "Diesen Bon gibts hier nich. Vielleicht is der schon im Mülleimer gelandet.",
            portal_title,
        ), status_code=404)
    status = _invitation_status(inv)
    if status == "revoked":
        return HTMLResponse(_invite_error_page(
            "ungültig",
            "Erna hat den Zettel zerrissen. Lass dir einen neuen geben.",
            portal_title,
        ), status_code=410)
    if status == "expired":
        return HTMLResponse(_invite_error_page(
            "abgelaufen",
            "Den Bon haste zu lange in der Hosentasche gehabt. Frag nach nem frischen.",
            portal_title,
        ), status_code=410)
    if status == "accepted":
        return HTMLResponse(_invite_error_page(
            "schon eingelöst",
            "Den Bon hat schon jemand benutzt. Geh einfach durch die Tür wie immer.",
            portal_title,
        ), status_code=410)

    # Open — render form
    role = inv["role"]
    inviter = inv.get("created_by_display_name") or inv.get("created_by_username") or "Admin"
    hint = inv.get("email_hint") or ""
    role_label = {"admin": "Admin", "operator": "Operator", "viewer": "Viewer",
                  "messages": "Mitteilungen"}.get(role, role)

    zettel_rows = (
        f'<div class="zettel-row"><span class="k">Schickt dich</span>'
        f'<span class="v">{html.escape(inviter)}</span></div>'
        f'<div class="zettel-row"><span class="k">Du bist</span>'
        f'<span class="v"><span class="rolle-stempel role-{html.escape(role)}">{html.escape(role_label)}</span></span></div>'
    )
    if hint:
        zettel_rows += (
            f'<div class="zettel-row"><span class="k">Notiz</span>'
            f'<span class="v">{html.escape(hint)}</span></div>'
        )

    body = f"""
    <div class="eyebrow">Bon fuer einen Account</div>
    <h1>Hömma, komm rein!</h1>
    <p class="intro">Du hast nen Bon fuer'n <b>{html.escape(role_label)}</b>-Account.
    Sach mir nur kurz wie wa dich nennen sollen und welches Passwort du dir gibst &mdash; dann biste drin.</p>

    <div class="zettel">{zettel_rows}</div>

    <div class="error" id="error"><b>Moment!</b><span id="error-msg"></span></div>

    <form id="invite-form" autocomplete="off">
      <div class="feld">
        <label for="username">Wie sollnwa dich nennen? <span class="req">*</span></label>
        <input type="text" id="username" name="username" autocomplete="off" required autofocus
               minlength="2" maxlength="80" placeholder="z.B. erna, anna, max.mustermann">
        <div class="hint">2-80 Zeichen, nur a-z A-Z 0-9 . _ - @</div>
      </div>
      <div class="feld">
        <label for="display_name">Klarname <span class="note">wenn de magst</span></label>
        <input type="text" id="display_name" name="display_name" autocomplete="off"
               maxlength="80" placeholder="z.B. Erna Müller">
      </div>
      <div class="feld">
        <label for="password">Dein Passwort <span class="req">*</span></label>
        <input type="password" id="password" name="password" autocomplete="new-password" required minlength="8" placeholder="mind. 8 Zeichen">
        <div class="hint">Nix einfaches. Geheim halten.</div>
      </div>
      <div class="feld">
        <label for="password2">Nochma das Passwort <span class="req">*</span></label>
        <input type="password" id="password2" name="password2" autocomplete="new-password" required minlength="8" placeholder="zur Sicherheit">
      </div>
      <button type="submit" class="btn" id="submit-btn">Tür auf · Reinkommen</button>
    </form>
    """

    script = """
    <script>
      const tokenStr = """ + json.dumps(token) + """;
      const form = document.getElementById('invite-form');
      const errEl = document.getElementById('error');
      const errMsg = document.getElementById('error-msg');
      const btn = document.getElementById('submit-btn');
      function showError(msg) { errMsg.textContent = ' ' + msg; errEl.classList.add('show'); }
      function clearError() { errEl.classList.remove('show'); errMsg.textContent = ''; }
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearError();
        const u = document.getElementById('username').value.trim();
        const dn = document.getElementById('display_name').value.trim();
        const p1 = document.getElementById('password').value;
        const p2 = document.getElementById('password2').value;
        if (p1 !== p2) { showError('Die zwei Passwoerter sind nich gleich.'); return; }
        if (p1.length < 8) { showError('Passwort muss mind. 8 Zeichen ham.'); return; }
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> einen Moment …';
        try {
          const r = await fetch('/invite/' + encodeURIComponent(tokenStr), {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({username: u, display_name: dn, password: p1}),
          });
          const data = await r.json().catch(() => ({}));
          if (r.ok && data.ok) {
            window.location.href = data.redirect || '/admin';
          } else {
            showError(data.error || data.detail || ('Klappt grad nich (HTTP ' + r.status + ')'));
            btn.disabled = false;
            btn.textContent = 'Tür auf · Reinkommen';
          }
        } catch (err) {
          showError('Verbindung weg: ' + err.message);
          btn.disabled = false;
          btn.textContent = 'Tür auf · Reinkommen';
        }
      });
    </script>
    """

    with open(_INVITE_PATH, encoding="utf-8") as f:
        page = f.read()
    page = page.replace("{{ADMIN_PORTAL_TITLE}}", portal_title)
    page = page.replace("{{BODY}}", body)
    page = page.replace("{{SCRIPT}}", script)
    return HTMLResponse(page)


class InviteAcceptBody(BaseModel):
    username: str = Field(min_length=2, max_length=80)
    display_name: str = Field(default="", max_length=80)
    password: str = Field(min_length=8, max_length=200)

    @field_validator("username")
    @classmethod
    def _check_username(cls, v: str) -> str:
        if not _USERNAME_RE.fullmatch(v):
            raise ValueError("Username darf nur a-zA-Z0-9._-@ enthalten (2-80 Zeichen)")
        return v


@router.post("/invite/{token}")
async def accept_invite(token: str, body: InviteAcceptBody, request: Request):
    if not _INVITE_TOKEN_RE.fullmatch(token):
        raise HTTPException(status_code=400, detail="Ungueltiger Token")
    inv = await database.get_invitation_by_token(token)
    if not inv:
        raise HTTPException(status_code=404, detail="Einladung nicht gefunden")
    status = _invitation_status(inv)
    if status != "open":
        msg = {
            "revoked": "Diese Einladung wurde widerrufen.",
            "expired": "Diese Einladung ist abgelaufen.",
            "accepted": "Diese Einladung wurde bereits angenommen.",
        }.get(status, "Einladung nicht mehr offen.")
        raise HTTPException(status_code=410, detail=msg)

    existing = await database.get_admin_user_by_username(body.username)
    if existing:
        raise HTTPException(status_code=409, detail="Benutzername bereits vergeben")

    user_id = await database.create_admin_user(
        username=body.username,
        display_name=body.display_name or None,
        email=None,
        password_hash=admin_auth.hash_password(body.password),
        is_active=True,
        role=inv["role"],
    )

    ok = await database.accept_invitation(inv["id"], user_id)
    if not ok:
        # Race: jemand anders hat dieselbe Einladung gleichzeitig angenommen.
        # Den eben angelegten User wieder loeschen damit kein Phantom-Account bleibt.
        await database.delete_admin_user(user_id)
        raise HTTPException(
            status_code=409,
            detail="Einladung wurde inzwischen anderweitig angenommen oder widerrufen.",
        )

    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    session_token, expires = await admin_auth.create_session(user_id, ip, ua)
    response = JSONResponse({"ok": True, "redirect": "/admin"})
    _set_session_cookie(response, session_token, expires, request)
    return response


@router.post("/admin/logout")
async def do_logout(request: Request):
    token = request.cookies.get(admin_auth.SESSION_COOKIE)
    if token:
        await admin_auth.revoke_session(token)
    response = JSONResponse({"ok": True, "redirect": "/admin/login"})
    response.delete_cookie(admin_auth.SESSION_COOKIE, path="/admin")
    return response


@router.get("/admin/api/whoami")
async def whoami(user: dict = Depends(_require_admin)):
    return {
        "id": user["user_id"],
        "username": user["username"],
        "display_name": user.get("display_name"),
        "email": user.get("email"),
        "sso_provider": user.get("sso_provider"),
        "role": user.get("role") or "admin",
    }


# ── Admin API Tokens ─────────────────────────────────────────────────────────

_VALID_TOKEN_SCOPES = {"read", "full"}
_TOKEN_LABEL_RE = re.compile(r"^[\w \-._:/+]{1,80}$")


class ApiTokenCreateRequest(BaseModel):
    label: str = Field(default="", max_length=80)
    scope: str = "read"
    ttl_hours: Optional[int] = Field(default=24, ge=0, le=24 * 365)

    @field_validator("scope")
    @classmethod
    def _check_scope(cls, v: str) -> str:
        if v not in _VALID_TOKEN_SCOPES:
            raise ValueError(f"scope muss eine von {sorted(_VALID_TOKEN_SCOPES)} sein")
        return v

    @field_validator("label")
    @classmethod
    def _check_label(cls, v: str) -> str:
        v = (v or "").strip()
        if not v:
            return ""
        if not _TOKEN_LABEL_RE.fullmatch(v):
            raise ValueError("Label: nur Buchstaben, Ziffern, Leerzeichen, .-_:/+ (max 80)")
        return v


def _public_api_token(tok: dict, raw: str | None = None) -> dict:
    """Wandelt eine DB-Token-Row in die UI-Repraesentation. Raw-Token nur
    inkludiert wenn explizit uebergeben (= einmal beim Create)."""
    out = {
        "id": tok["id"],
        "user_id": tok["user_id"],
        "username": tok.get("username"),
        "display_name": tok.get("display_name"),
        "label": tok.get("label") or "",
        "scope": tok.get("scope") or "read",
        "created_at": tok.get("created_at"),
        "expires_at": tok.get("expires_at"),
        "last_used_at": tok.get("last_used_at"),
        "revoked_at": tok.get("revoked_at"),
    }
    if raw is not None:
        out["token"] = raw
    return out


@router.get("/admin/api/admin-tokens")
async def list_api_tokens(all: int = 0, user: dict = Depends(_require_admin)):
    """Listet Tokens des aktuellen Users (oder aller, wenn all=1 + admin-Rolle).
    Token-Routes sind via _require_admin nur per Session erreichbar."""
    show_all = bool(all) and (user.get("role") or "admin") == "admin"
    rows = await database.list_admin_api_tokens(
        user_id=None if show_all else user["user_id"]
    )
    return [_public_api_token(r) for r in rows]


@router.post("/admin/api/admin-tokens")
async def create_api_token(
    body: ApiTokenCreateRequest, user: dict = Depends(_require_admin)
):
    """Erzeugt einen neuen API-Token fuer den eingeloggten User.
    Token wird nur einmal — in der Response — als Klartext geliefert."""
    raw, digest = admin_auth.generate_api_token()
    expires_at = admin_auth.format_api_token_expiry(body.ttl_hours)
    token_id = await database.create_admin_api_token(
        user_id=user["user_id"],
        label=body.label or None,
        token_hash=digest,
        scope=body.scope,
        expires_at=expires_at,
    )
    tok = await database.get_admin_api_token_by_id(token_id)
    return _public_api_token(tok, raw=raw)


@router.delete("/admin/api/admin-tokens/{token_id}")
async def revoke_api_token(
    token_id: int, user: dict = Depends(_require_admin)
):
    """Setzt revoked_at — Token ist sofort ungueltig. Eigene oder, als Admin,
    fremde Tokens. Antwort identisch fuer nicht-existente Tokens (vermeidet
    Enumeration ueber 404 vs 403)."""
    tok = await database.get_admin_api_token_by_id(token_id)
    if not tok:
        return {"ok": True}
    is_admin = (user.get("role") or "admin") == "admin"
    if tok["user_id"] != user["user_id"] and not is_admin:
        raise HTTPException(status_code=403, detail="Fremder Token")
    await database.revoke_admin_api_token(token_id)
    return {"ok": True}


@router.delete("/admin/api/admin-tokens/{token_id}/delete")
async def delete_api_token(
    token_id: int, user: dict = Depends(_require_admin)
):
    """Hard-Delete eines (idealerweise schon revoked) Tokens — fuer Aufraeumen."""
    tok = await database.get_admin_api_token_by_id(token_id)
    if not tok:
        return {"ok": True}
    is_admin = (user.get("role") or "admin") == "admin"
    if tok["user_id"] != user["user_id"] and not is_admin:
        raise HTTPException(status_code=403, detail="Fremder Token")
    await database.delete_admin_api_token(token_id)
    return {"ok": True}


# ── Microsoft Entra ID SSO ────────────────────────────────────────────────────

# ── Entra SSO: alter Server-Redirect-Flow ENTFERNT ────────────────────────────
# /admin/sso/login + /admin/sso/callback (Authorization-Code) wurden durch den
# MSAL-Popup-Flow ersetzt: Frontend loginPopup → POST /api/auth/azure/verify
# (siehe oben). Konfiguration jetzt via ENV GRAPH_TENANT_ID/GRAPH_CLIENT_ID
# (config.azure_sso_active), nicht mehr Runtime-Settings sso_*.


# ── Admin User Management ─────────────────────────────────────────────────────

_VALID_ROLES = set(database.ADMIN_ROLES)


def _is_active_admin(u: dict) -> bool:
    return bool(u.get("is_active")) and (u.get("role") or "admin") == "admin"


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=2, max_length=80)
    display_name: str = Field(default="", max_length=80)
    email: str = Field(default="", max_length=200)
    password: str = Field(min_length=8, max_length=200)
    is_active: bool = True
    role: str = "admin"

    @field_validator("username")
    @classmethod
    def _check_username(cls, v: str) -> str:
        if not _USERNAME_RE.fullmatch(v):
            raise ValueError("Username darf nur a-zA-Z0-9._-@ enthalten (2-80 Zeichen)")
        return v

    @field_validator("role")
    @classmethod
    def _check_role(cls, v: str) -> str:
        if v not in _VALID_ROLES:
            raise ValueError(f"role muss eine von {sorted(_VALID_ROLES)} sein")
        return v


class UserUpdateRequest(BaseModel):
    display_name: Optional[str] = Field(default=None, max_length=80)
    email: Optional[str] = Field(default=None, max_length=200)
    password: Optional[str] = Field(default=None, min_length=8, max_length=200)
    is_active: Optional[bool] = None
    role: Optional[str] = None

    @field_validator("role")
    @classmethod
    def _check_role(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if v not in _VALID_ROLES:
            raise ValueError(f"role muss eine von {sorted(_VALID_ROLES)} sein")
        return v


def _public_user(u: dict) -> dict:
    return {
        "id": u["id"],
        "username": u["username"],
        "display_name": u.get("display_name"),
        "email": u.get("email"),
        "is_active": bool(u.get("is_active")),
        "role": u.get("role") or "admin",
        "created_at": u.get("created_at"),
        "last_login": u.get("last_login"),
        "sso_provider": u.get("sso_provider"),
        "has_password": bool(u.get("password_hash")),
    }


@router.get("/admin/api/users", dependencies=[Depends(_require_admin)])
async def list_users():
    users = await database.get_admin_users()
    return [_public_user(u) for u in users]


@router.post("/admin/api/users", dependencies=[Depends(_require_admin)])
async def create_user(body: UserCreateRequest):
    existing = await database.get_admin_user_by_username(body.username)
    if existing:
        raise HTTPException(status_code=409, detail="Username bereits vergeben")
    user_id = await database.create_admin_user(
        username=body.username,
        display_name=body.display_name or None,
        email=body.email or None,
        password_hash=admin_auth.hash_password(body.password),
        is_active=body.is_active,
        role=body.role,
    )
    user = await database.get_admin_user_by_id(user_id)
    return _public_user(user)


@router.patch("/admin/api/users/{user_id}", dependencies=[Depends(_require_admin)])
async def update_user(user_id: int, body: UserUpdateRequest, request: Request):
    user = await database.get_admin_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User nicht gefunden")

    # Safeguard: den letzten aktiven Admin weder deaktivieren noch herabstufen
    if _is_active_admin(user) and await database.count_active_admin_role() <= 1:
        if body.is_active is False:
            raise HTTPException(status_code=400, detail="Letzter aktiver Admin kann nicht deaktiviert werden")
        if body.role and body.role != "admin":
            raise HTTPException(status_code=400, detail="Letzter aktiver Admin kann nicht herabgestuft werden")

    await database.update_admin_user(
        user_id,
        display_name=body.display_name,
        email=body.email,
        password_hash=(admin_auth.hash_password(body.password) if body.password else None),
        is_active=body.is_active,
        role=body.role,
    )
    # Bei deaktivieren: alle bestehenden Sessions des Users wegwerfen
    if body.is_active is False:
        await database.delete_user_sessions(user_id)
    elif body.password:
        # Passwort zurueckgesetzt: alte Sessions (evtl. gestohlene Cookies)
        # ungueltig machen — die eigene laufende Session bleibt bestehen.
        await database.delete_user_sessions(
            user_id, keep_token=request.cookies.get(admin_auth.SESSION_COOKIE))
    updated = await database.get_admin_user_by_id(user_id)
    return _public_user(updated)


@router.delete("/admin/api/users/{user_id}", dependencies=[Depends(_require_admin)])
async def delete_user(user_id: int, current: dict = Depends(_require_admin)):
    user = await database.get_admin_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User nicht gefunden")
    if current["user_id"] == user_id:
        raise HTTPException(status_code=400, detail="Du kannst dich nicht selbst löschen")
    if _is_active_admin(user) and await database.count_active_admin_role() <= 1:
        raise HTTPException(status_code=400, detail="Letzter aktiver Admin kann nicht gelöscht werden")
    await database.delete_user_sessions(user_id)
    await database.delete_admin_user(user_id)
    return {"ok": True}


@router.post("/admin/api/users/me/change-password",
             dependencies=[Depends(_require_admin)])
async def change_own_password(
    request: Request,
    current: dict = Depends(_require_admin),
):
    # Body als JSON: {old_password, new_password}
    payload = await request.json()
    old_pw = (payload.get("old_password") or "").strip()
    new_pw = (payload.get("new_password") or "").strip()
    if len(new_pw) < 8:
        raise HTTPException(status_code=400, detail="Neues Passwort muss mind. 8 Zeichen haben")

    user = await database.get_admin_user_by_id(current["user_id"])
    if not user:
        raise HTTPException(status_code=404, detail="User nicht gefunden")

    if not user.get("password_hash"):
        raise HTTPException(
            status_code=400,
            detail="Dieser Account hat kein lokales Passwort (SSO-only). "
                   "Login läuft über Microsoft-SSO.",
        )

    if not admin_auth.verify_password(old_pw, user.get("password_hash")):
        raise HTTPException(status_code=403, detail="Aktuelles Passwort ist falsch")

    await database.update_admin_user(
        user["id"], password_hash=admin_auth.hash_password(new_pw)
    )

    # Alle bestehenden Sessions wegwerfen — gestohlene Cookies sollen nach
    # Passwort-Rotation nicht weiterleben.
    await database.delete_user_sessions(user["id"])

    # Frische Session ausstellen, damit der Admin nicht ausgeloggt wird
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    new_token, expires = await admin_auth.create_session(user["id"], ip, ua)
    response = JSONResponse({"ok": True})
    _set_session_cookie(response, new_token, expires, request)
    return response


# ── Invitations ──────────────────────────────────────────────────────────────

class InvitationCreateRequest(BaseModel):
    role: str = "viewer"
    email_hint: str = Field(default="", max_length=120)
    valid_days: int = Field(default=7, ge=1, le=90)

    @field_validator("role")
    @classmethod
    def _check_role(cls, v: str) -> str:
        if v not in _VALID_ROLES:
            raise ValueError(f"role muss eine von {sorted(_VALID_ROLES)} sein")
        return v

    @field_validator("email_hint")
    @classmethod
    def _check_hint(cls, v: str) -> str:
        v = (v or "").strip()
        if v and not _NO_CTRL_RE.fullmatch(v):
            raise ValueError("email_hint enthaelt Steuerzeichen")
        return v


def _invitation_status(inv: dict) -> str:
    if inv.get("revoked_at"):
        return "revoked"
    if inv.get("accepted_at"):
        return "accepted"
    expires = inv.get("expires_at") or ""
    try:
        exp_dt = datetime.fromisoformat(expires.replace(" ", "T"))
        if exp_dt < datetime.utcnow():
            return "expired"
    except Exception:
        pass
    return "open"


def _public_invitation(inv: dict, request: Request | None = None) -> dict:
    status = _invitation_status(inv)
    url = None
    if status == "open" and request is not None:
        scheme = "https" if _is_https_request(request) else request.url.scheme
        host = request.headers.get("host") or request.url.netloc
        url = f"{scheme}://{host}/invite/{inv['token']}"
    return {
        "id": inv["id"],
        "role": inv["role"],
        "email_hint": inv.get("email_hint") or "",
        "created_at": inv.get("created_at"),
        "created_by": inv.get("created_by"),
        "created_by_username": inv.get("created_by_username"),
        "created_by_display_name": inv.get("created_by_display_name"),
        "expires_at": inv.get("expires_at"),
        "accepted_at": inv.get("accepted_at"),
        "accepted_username": inv.get("accepted_username"),
        "accepted_display_name": inv.get("accepted_display_name"),
        "revoked_at": inv.get("revoked_at"),
        "status": status,
        "url": url,
    }


@router.get("/admin/api/invitations")
async def list_invitations(request: Request, user: dict = Depends(_require_admin)):
    """Liste der Einladungen. Den Link (mit Token) sieht nur ein Admin in der
    Browser-Session: wer eine offene Admin-Einladung liest, kann sie annehmen
    — fuer viewer/operator oder ein read-Token waere das ein Weg zum Admin."""
    rows = await database.list_invitations()
    reveal = _is_admin_browser_session(request, user)
    return [_public_invitation(r, request if reveal else None) for r in rows]


@router.post("/admin/api/invitations", dependencies=[Depends(_require_admin)])
async def create_invitation(
    request: Request,
    body: InvitationCreateRequest,
    current: dict = Depends(_require_admin),
):
    from datetime import timedelta
    token = secrets.token_urlsafe(32)
    expires_at = (datetime.utcnow() + timedelta(days=body.valid_days)).strftime("%Y-%m-%d %H:%M:%S")
    inv_id = await database.create_invitation(
        token=token,
        role=body.role,
        email_hint=body.email_hint or None,
        created_by=current["user_id"],
        expires_at=expires_at,
    )
    inv = await database.get_invitation_by_id(inv_id)
    return _public_invitation(inv, request)


@router.post("/admin/api/invitations/{inv_id}/revoke",
             dependencies=[Depends(_require_admin)])
async def revoke_invitation(inv_id: int, request: Request):
    ok = await database.revoke_invitation(inv_id)
    if not ok:
        raise HTTPException(
            status_code=400,
            detail="Einladung nicht offen (bereits angenommen, abgelaufen oder widerrufen)",
        )
    inv = await database.get_invitation_by_id(inv_id)
    return _public_invitation(inv, request)


@router.delete("/admin/api/invitations/{inv_id}",
               dependencies=[Depends(_require_admin)])
async def delete_invitation(inv_id: int):
    inv = await database.get_invitation_by_id(inv_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Einladung nicht gefunden")
    await database.delete_invitation(inv_id)
    return {"ok": True}


# ── Packages (Whitelist) ──────────────────────────────────────────────────────

class EnabledPackage(BaseModel):
    name: str
    display_name: str
    category: str = "Allgemein"
    type: str = "choco"
    filename: str | None = None
    size_bytes: int | None = None
    install_args: str | None = None
    uninstall_cmd: str | None = None
    detection_name: str | None = None
    current_version_id: int | None = None
    archive_type: str | None = None
    entry_point: str | None = None
    winget_publisher: str | None = None
    version_pin: str | None = None
    winget_scope: str | None = None
    required: int = 0
    notes: str | None = None
    staged_rollout: int = 0
    hidden_in_kiosk: int = 0
    auto_advance: int = 0
    install_timeout: int = 120
    uninstall_timeout: int | None = None
    run_as_user: int = 0
    check_reboot: int = 0
    hide_uninstall: int = 0
    process_check: str = ""
    plugin_host: str | None = None
    plugin_folder: str | None = None
    ext_id: str | None = None
    ext_version: str | None = None
    ext_managed_cfg: str | None = None


class SearchResult(BaseModel):
    name: str
    display_name: str
    description: str
    enabled: bool


class EnableRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    display_name: str = Field(min_length=1, max_length=80)
    category: str = Field(default="Allgemein", min_length=1, max_length=40)
    install_timeout: int | None = Field(default=None, ge=30, le=3600)
    uninstall_timeout: int | None = Field(default=None, ge=30, le=3600)
    run_as_user: int | None = Field(default=None, ge=0, le=1)
    check_reboot: int | None = Field(default=None, ge=0, le=1)
    hide_uninstall: int | None = Field(default=None, ge=0, le=1)
    install_args: str | None = Field(default=None, max_length=500)
    process_check: str | None = Field(default=None, max_length=500)
    uninstall_cmd: str | None = Field(default=None, max_length=500)

    @field_validator("install_args", "process_check", "uninstall_cmd")
    @classmethod
    def _check_no_ctrl_optional(cls, v):
        if v and not _NO_CTRL_RE.fullmatch(v):
            raise ValueError("Feld enthält Steuerzeichen oder Zeilenumbrüche")
        return v

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        if not _PKG_NAME_RE.fullmatch(v):
            raise ValueError("Paketname enthält ungültige Zeichen")
        return v

    @field_validator("display_name", "category")
    @classmethod
    def _check_text(cls, v: str) -> str:
        if not _TEXT_RE.fullmatch(v):
            raise ValueError("Text enthält ungültige Zeichen")
        return v


@router.get("/admin/api/enabled", response_model=list[EnabledPackage],
            dependencies=[Depends(_require_admin)])
async def get_enabled():
    rows = await database.get_packages()
    return [EnabledPackage(**r) for r in rows]


@router.get("/admin/api/search", response_model=list[SearchResult],
            dependencies=[Depends(_require_admin)])
async def search_packages(q: str = Query(default="", min_length=0, max_length=100)):
    chocos = await database.get_cached_chocos()
    if chocos is None:
        try:
            fresh = await get_rmm_client().get_chocos()
            chocos = [pkg.get("name", "") for pkg in fresh if pkg.get("name")]
            await database.save_chocos_cache(chocos)
        except Exception:
            logger.exception("Tactical-Chocos-Fetch fehlgeschlagen")
            raise HTTPException(status_code=502, detail="Tactical RMM nicht erreichbar")

    name_map = await database.get_name_map()
    q_lower = q.lower().strip()

    results = []
    for name in chocos:
        if not name:
            continue
        if q_lower and q_lower not in name.lower():
            continue
        results.append(SearchResult(
            name=name,
            display_name=name_map.get(name, name),
            description="",
            enabled=name in name_map,
        ))
        if len(results) >= 30:
            break

    return results


@router.post("/admin/api/enable", dependencies=[Depends(_require_admin)])
async def enable_package(body: EnableRequest):
    await database.upsert_package(body.name, body.display_name or body.name, body.category)
    rows = await database.get_packages()
    return {"ok": True, "total": len(rows)}


@router.get("/admin/api/plugin-hosts", dependencies=[Depends(_require_admin)])
async def list_plugin_hosts():
    """Liste der unterstuetzten Plugin-Hosts (Notepad++, KeePass, ...)."""
    return {"hosts": plugin_hosts.list_hosts()}


@router.delete("/admin/api/enable/{name}", dependencies=[Depends(_require_admin)])
async def disable_package(name: str):
    """
    Entfernt ein Paket aus der Whitelist. Bei custom-Paketen werden alle
    Versionen, Installations-Tracking-Daten und ungenutzte Dateien
    aufgeräumt. Geteilte Uploads (selber Hash anderswo verwendet) bleiben.
    """
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")

    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")

    # Alle SHA-256-Hashes einsammeln (flache + alle Versionen)
    shas: set[str] = set()
    if pkg.get("sha256"):
        shas.add(pkg["sha256"])
    for v in await database.get_package_versions(name):
        if v.get("sha256"):
            shas.add(v["sha256"])

    # Tracking + Versionen + Paket aufräumen
    await database.delete_installations_for_package(name)
    await database.delete_versions_for_package(name)
    await database.delete_package(name)

    # Files: nur löschen wenn niemand sonst den Hash nutzt
    for sha in shas:
        pkg_users = await database.sha256_usage_count(sha)
        ver_users = await database.count_versions_with_sha(sha)
        if pkg_users == 0 and ver_users == 0:
            file_uploads.delete_file(sha)

    rows = await database.get_packages()
    return {"ok": True, "total": len(rows)}


@router.patch("/admin/api/enable/{name}", dependencies=[Depends(_require_admin)])
async def update_package(name: str, body: EnableRequest):
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht aktiv")

    ptype = pkg.get("type") or "choco"
    if ptype == "custom":
        await database.upsert_custom_package(
            name=name,
            display_name=body.display_name or pkg["display_name"],
            category=body.category,
            filename=pkg.get("filename") or name,
            sha256=pkg.get("sha256") or "",
            size_bytes=pkg.get("size_bytes") or 0,
            install_args=pkg.get("install_args") or "",
            uninstall_cmd=pkg.get("uninstall_cmd"),
            detection_name=pkg.get("detection_name"),
        )
    elif ptype == "winget":
        await database.update_winget_package(
            name=name,
            display_name=body.display_name or pkg["display_name"],
            category=body.category,
            version_pin=pkg.get("version_pin"),
        )
    elif ptype == "plugin":
        await database.upsert_plugin_package(
            name=name,
            display_name=body.display_name or pkg["display_name"],
            category=body.category,
            plugin_host=pkg.get("plugin_host") or "",
            plugin_folder=pkg.get("plugin_folder") or "",
            filename=pkg.get("filename") or name,
            sha256=pkg.get("sha256") or "",
            size_bytes=pkg.get("size_bytes") or 0,
        )
    else:
        await database.upsert_package(name, body.display_name or name, body.category)
    # install_timeout + check_reboot + hide_uninstall + install_args + process_check
    updates = {}
    if body.install_timeout is not None:
        updates["install_timeout"] = body.install_timeout
    if body.uninstall_timeout is not None:
        updates["uninstall_timeout"] = body.uninstall_timeout or None
    if body.run_as_user is not None:
        updates["run_as_user"] = body.run_as_user
    if body.check_reboot is not None:
        updates["check_reboot"] = body.check_reboot
    if body.hide_uninstall is not None:
        updates["hide_uninstall"] = body.hide_uninstall
    if body.install_args is not None:
        updates["install_args"] = body.install_args
    if body.process_check is not None:
        updates["process_check"] = body.process_check
    # uninstall_cmd nur fuer winget zulassen — custom hat eigenen Upsert-Pfad,
    # plugin/choco haben kein Konzept dafuer.
    if body.uninstall_cmd is not None and ptype == "winget":
        updates["uninstall_cmd"] = body.uninstall_cmd.strip() or None
    _check_peruser_install_consistency(
        updates.get("install_args", pkg.get("install_args") or ""),
        updates.get("run_as_user", pkg.get("run_as_user") or 0),
    )
    if updates:
        async with database._db() as db:
            sets = ", ".join(f"{k} = ?" for k in updates)
            vals = list(updates.values()) + [name]
            await db.execute(f"UPDATE packages SET {sets} WHERE name = ?", vals)
            await db.commit()
    return {"ok": True}


class CustomUpdateRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=80)
    category: str = Field(default="Custom", min_length=1, max_length=40)
    install_args: str = Field(default="", max_length=500)
    uninstall_cmd: str = Field(default="", max_length=1000)
    detection_name: str = Field(default="", max_length=200)
    entry_point: str = Field(default="", max_length=500)  # nur für archive
    install_timeout: int = Field(default=120, ge=30, le=3600)
    uninstall_timeout: int | None = Field(default=None, ge=30, le=3600)
    run_as_user: int = Field(default=0, ge=0, le=1)
    check_reboot: int = Field(default=0, ge=0, le=1)

    @field_validator("display_name", "category")
    @classmethod
    def _check_text(cls, v: str) -> str:
        if not _TEXT_RE.fullmatch(v):
            raise ValueError("Text enthält ungültige Zeichen")
        return v

    @field_validator("install_args", "uninstall_cmd", "detection_name", "entry_point")
    @classmethod
    def _check_no_ctrl(cls, v: str) -> str:
        if v and not _NO_CTRL_RE.fullmatch(v):
            raise ValueError("Feld enthält Steuerzeichen oder Zeilenumbrüche")
        return v


@router.get("/admin/api/custom/{name}/detect-uninstall",
            dependencies=[Depends(_require_admin)])
async def detect_uninstall_cmd(name: str):
    """
    Scannt die letzten-aktiven Agents über die Tactical-API und sucht
    nach einem installierten Programm, dessen Name dem detection_name
    des Pakets entspricht. Gibt den Uninstall-Command aus der Windows-
    Registry zurück (kommt 1:1 von Tactical).
    """
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    if pkg.get("type") != "custom":
        raise HTTPException(status_code=400, detail="Nur für custom-Pakete")

    needle = (pkg.get("detection_name") or pkg.get("display_name") or name).lower().strip()
    if not needle:
        raise HTTPException(status_code=400, detail="Kein detection_name gesetzt — zuerst im Feld ausfüllen.")

    agents = await database.get_agents()
    # Neueste last_seen zuerst, max 30 Agents pro Scan (gegen Durchlauf-Zeit)
    agents.sort(key=lambda a: a.get("last_seen") or "", reverse=True)
    agents = agents[:30]

    tactical = get_rmm_client()
    scanned = 0
    for agent in agents:
        try:
            sw = await tactical.get_installed_software(agent["agent_id"])
        except Exception:
            continue
        scanned += 1
        for item in sw:
            iname = (item.get("name") or "").lower()
            if not iname:
                continue
            if needle in iname or iname in needle:
                un = (item.get("uninstall") or "").strip()
                if un:
                    return {
                        "ok": True,
                        "uninstall_cmd": un,
                        "matched_name": item.get("name"),
                        "agent_hostname": agent.get("hostname"),
                        "agents_scanned": scanned,
                    }
    return {
        "ok": False,
        "uninstall_cmd": "",
        "agents_scanned": scanned,
        "detail": f"Kein passender Eintrag auf {scanned} Agents gefunden. Paket muss auf mindestens einem Gerät installiert sein und Tactical's Software-Scan muss durchgelaufen sein.",
    }


@router.patch("/admin/api/custom/{name}", dependencies=[Depends(_require_admin)])
async def update_custom_package(name: str, body: CustomUpdateRequest):
    """
    Vollständiges Update eines custom-Pakets — Display-Name, Kategorie,
    Args, Uninstall-Command, Detection-Name und (für Archive) Entry-Point.
    Bei Archive-Paketen wird der neue Entry-Point gegen die archive_entries
    der current-Version validiert und auch in package_versions gespeichert.

    Datei (sha256/filename/size) bleibt unverändert; für eine neue Datei
    das Paket im Edit-Panel hochladen (= neue Version).
    """
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    if pkg.get("type") != "custom":
        raise HTTPException(status_code=400, detail="Kein custom-Paket")

    _check_peruser_install_consistency(body.install_args.strip(), body.run_as_user)

    archive_type = pkg.get("archive_type") or "single"
    eff_entry = pkg.get("entry_point")

    # Entry-Point nur bei Archive-Paketen erlaubt + gegen die current-Version validieren
    if body.entry_point.strip():
        if archive_type != "archive":
            raise HTTPException(
                status_code=400,
                detail="Entry-Point ist nur für Archive-Pakete relevant",
            )
        new_entry = body.entry_point.strip().replace("\\", "/")
        cv = await database.get_current_package_version(name)
        if not cv:
            raise HTTPException(
                status_code=400, detail="Keine current-Version vorhanden"
            )
        import json as _json
        try:
            entries = _json.loads(cv.get("archive_entries") or "[]")
        except Exception:
            entries = []
        if new_entry not in entries:
            raise HTTPException(
                status_code=400,
                detail=f"Entry-Point '{new_entry}' ist nicht im Archiv enthalten",
            )
        # Auch in der current-Version aktualisieren, damit set_current beim
        # Wechsel/Re-Apply den neuen Wert übernimmt
        await database.update_version_entry_point(cv["id"], new_entry)
        eff_entry = new_entry

    await database.upsert_custom_package(
        name=name,
        display_name=body.display_name.strip() or pkg["display_name"],
        category=body.category.strip() or "Custom",
        filename=pkg["filename"],
        sha256=pkg["sha256"],
        size_bytes=pkg["size_bytes"] or 0,
        install_args=body.install_args.strip() or "",
        uninstall_cmd=(body.uninstall_cmd.strip() or None),
        detection_name=(body.detection_name.strip() or None),
        archive_type=archive_type,
        entry_point=eff_entry,
    )
    # install_timeout + uninstall_timeout + run_as_user + check_reboot separat updaten
    async with database._db() as db:
        await db.execute(
            "UPDATE packages SET install_timeout = ?, uninstall_timeout = ?, "
            "run_as_user = ?, check_reboot = ? WHERE name = ?",
            (
                body.install_timeout, body.uninstall_timeout,
                body.run_as_user, body.check_reboot, name,
            ),
        )
        await db.commit()
    return {"ok": True}


# ── Package Versions + Push-Update ────────────────────────────────────────────

@router.get("/admin/api/packages/{name}/versions", dependencies=[Depends(_require_admin)])
async def list_package_versions(name: str):
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    versions = await database.get_package_versions(name)
    summary = await database.get_agent_installation_summary(name)
    return {
        "package": {
            "name": name,
            "display_name": pkg["display_name"],
            "type": pkg.get("type"),
            "current_version_id": pkg.get("current_version_id"),
        },
        "versions": versions,
        "installation_summary": summary,
    }


@router.get("/admin/api/packages/{name}/download", dependencies=[Depends(_require_admin)])
async def download_package_file(name: str):
    """Liefert die Original-Datei der aktuellen Version eines custom/plugin-
    Pakets (Admin-Download, z.B. fuer manuelle Installation). GET → fuer
    read-scope-Token erreichbar; kein Download-Token noetig."""
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    if (pkg.get("type") or "") not in ("custom", "plugin"):
        raise HTTPException(status_code=400, detail="Nur fuer custom/plugin-Pakete")
    ver = await database.get_current_package_version(name)
    if not ver or not ver.get("sha256"):
        raise HTTPException(status_code=404, detail="Keine aktuelle Version mit Datei")
    path = await asyncio.to_thread(file_uploads.find_file_path, ver["sha256"])
    if not path:
        raise HTTPException(status_code=404, detail="Datei nicht im Storage")
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=ver.get("filename") or os.path.basename(path),
    )


@router.get(
    "/admin/api/packages/{name}/versions/{version_id}/download",
    dependencies=[Depends(_require_admin)],
)
async def download_package_version_file(name: str, version_id: int):
    """Liefert die Original-Datei einer bestimmten Version (Admin-Download
    im UI, ueber Session-Auth). GET → read-scope-Token darf auch."""
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    ver = await database.get_package_version(version_id)
    if not ver or ver.get("package_name") != name:
        raise HTTPException(status_code=404, detail="Version nicht gefunden")
    if not ver.get("sha256"):
        raise HTTPException(status_code=404, detail="Version hat keine Datei")
    path = await asyncio.to_thread(file_uploads.find_file_path, ver["sha256"])
    if not path:
        raise HTTPException(status_code=404, detail="Datei nicht im Storage")
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=ver.get("filename") or os.path.basename(path),
    )


@router.post(
    "/admin/api/packages/{name}/versions/{version_id}/set-current",
    dependencies=[Depends(_require_admin)],
)
async def set_current_version(name: str, version_id: int):
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg or pkg.get("type") != "custom":
        raise HTTPException(status_code=404, detail="Custom-Paket nicht gefunden")
    try:
        await database.set_current_package_version(name, version_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "current_version_id": version_id}


@router.get(
    "/admin/api/packages/{name}/versions/{version_id}/files",
    dependencies=[Depends(_require_admin)],
)
async def list_version_files(name: str, version_id: int):
    """
    Listet ALLE Dateien im ZIP einer Archive-Version auf (für die
    Inhalt-verwalten-Ansicht).
    """
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg or pkg.get("type") != "custom":
        raise HTTPException(status_code=404, detail="Custom-Paket nicht gefunden")

    version = await database.get_package_version(version_id)
    if not version or version.get("package_name") != name:
        raise HTTPException(status_code=404, detail="Version nicht gefunden")
    if (version.get("archive_type") or "single") != "archive":
        raise HTTPException(
            status_code=400, detail="Nur für Programm-Ordner-Versionen verfügbar"
        )

    sha = version.get("sha256")
    if not sha:
        raise HTTPException(status_code=400, detail="Version hat keinen sha256")
    file_path = file_uploads.find_file_path(sha)
    if not file_path:
        raise HTTPException(status_code=404, detail="Archiv-Datei nicht im Storage")

    files = file_uploads.extract_archive_filelist(file_path)
    return {
        "version_id": version_id,
        "version_label": version.get("version_label"),
        "entry_point": version.get("entry_point"),
        "size_bytes": version.get("size_bytes"),
        "files": files,
        "total_files": len(files),
    }


@router.post(
    "/admin/api/packages/{name}/versions/{version_id}/edit",
    dependencies=[Depends(_require_admin)],
)
async def edit_archive_version(
    name: str,
    version_id: int,
    files: list[UploadFile] = File(default=[]),
    remove: str = Form(""),
    add_prefix: str = Form(""),
    version_label: str = Form(""),
    version_notes: str = Form(""),
    entry_point: str = Form(""),
    set_current: str = Form("true"),
):
    """
    Erzeugt aus einer bestehenden Archive-Version eine NEUE Version mit
    angepasstem Inhalt. `remove` ist eine JSON-Liste der Pfade die entfernt
    werden sollen, `files` sind neue Dateien die unter `add_prefix/<filename>`
    eingefügt werden. Bei Konflikt ersetzt die neue Datei die alte.

    Erzeugt eine neue package_versions-Row, lässt die Quell-Version unangetastet.
    Wenn set_current=true (Default), wird die neue Version sofort aktiv.
    """
    import json as _json

    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg or pkg.get("type") != "custom":
        raise HTTPException(status_code=404, detail="Custom-Paket nicht gefunden")

    source_version = await database.get_package_version(version_id)
    if not source_version or source_version.get("package_name") != name:
        raise HTTPException(status_code=404, detail="Version nicht gefunden")
    if (source_version.get("archive_type") or "single") != "archive":
        raise HTTPException(
            status_code=400, detail="Nur Archive-Versionen können bearbeitet werden"
        )

    source_sha = source_version.get("sha256")
    if not source_sha:
        raise HTTPException(status_code=400, detail="Source-Version hat kein Archiv")
    source_path = file_uploads.find_file_path(source_sha)
    if not source_path:
        raise HTTPException(status_code=404, detail="Source-Archiv nicht im Storage")

    try:
        remove_paths = _json.loads(remove) if remove else []
    except _json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="remove muss JSON-Array sein")
    if not isinstance(remove_paths, list):
        raise HTTPException(status_code=400, detail="remove muss JSON-Array sein")
    if not remove_paths and not files:
        raise HTTPException(
            status_code=400,
            detail="Mindestens eine Operation (Hinzufügen oder Löschen) erforderlich",
        )

    max_mb = await runtime_int("max_upload_mb")
    max_bytes = max_mb * 1024 * 1024

    final_path, total_size, sha256, all_files, executable_entries = (
        await file_uploads.edit_archive(
            source_path=source_path,
            remove_paths=set(remove_paths),
            add_files=files,
            add_prefix=add_prefix,
            max_size_bytes=max_bytes,
        )
    )

    # Entry-Point: vom Source erben wenn noch vorhanden, sonst expliziter Wert,
    # sonst auto-pick
    src_ep = (source_version.get("entry_point") or "").strip()
    requested = _validate_entry_point(entry_point or "")
    if requested:
        if requested not in executable_entries:
            raise HTTPException(
                status_code=400,
                detail=f"Angegebener Entry-Point nicht im Archiv: {requested}",
            )
        eff_entry = requested
    elif src_ep and src_ep in executable_entries:
        eff_entry = src_ep
    else:
        eff_entry = file_uploads.pick_default_entry(executable_entries)
        if not eff_entry:
            raise HTTPException(
                status_code=400, detail="Kein Entry-Point ermittelbar"
            )

    # Versions-Label
    existing_labels = await database.get_existing_version_labels(name)
    label = _validate_version_label(version_label)
    if not label:
        n = len(existing_labels) + 1
        while f"v{n}" in existing_labels:
            n += 1
        label = f"v{n}"
    if label in existing_labels:
        raise HTTPException(
            status_code=409, detail=f"Version-Label '{label}' existiert bereits",
        )

    archive_filename = os.path.basename(final_path)
    entries_json = _json.dumps(executable_entries)

    try:
        new_version_id = await database.add_package_version(
            package_name=name,
            version_label=label,
            filename=archive_filename,
            sha256=sha256,
            size_bytes=total_size,
            install_args=source_version.get("install_args") or pkg.get("install_args") or "",
            uninstall_cmd=source_version.get("uninstall_cmd") or pkg.get("uninstall_cmd"),
            notes=(version_notes.strip() or None),
            archive_type="archive",
            entry_point=eff_entry,
            archive_entries=entries_json,
        )
    except Exception:
        logger.exception("Version-Insert fehlgeschlagen")
        raise HTTPException(
            status_code=500, detail="Version konnte nicht angelegt werden"
        )

    set_current_flag = _parse_bool_form(set_current, default=True)
    if set_current_flag:
        await database.set_current_package_version(name, new_version_id)

    return {
        "ok":            True,
        "name":          name,
        "version":       {"id": new_version_id, "label": label, "is_current": set_current_flag},
        "size_bytes":    total_size,
        "sha256":        sha256,
        "entry_point":   eff_entry,
        "total_files":   len(all_files),
        "added":         len(files),
        "removed":       len(remove_paths),
    }


@router.delete(
    "/admin/api/packages/{name}/versions/{version_id}",
    dependencies=[Depends(_require_admin)],
)
async def delete_version(name: str, version_id: int):
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg or pkg.get("type") != "custom":
        raise HTTPException(status_code=404, detail="Custom-Paket nicht gefunden")

    try:
        deleted = await database.delete_package_version(version_id, expected_package_name=name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not deleted:
        raise HTTPException(status_code=404, detail="Version nicht gefunden")

    sha = deleted.get("sha256")
    if sha:
        pkg_users = await database.sha256_usage_count(sha)
        ver_users = await database.count_versions_with_sha(sha)
        if pkg_users == 0 and ver_users == 0:
            file_uploads.delete_file(sha)

    return {"ok": True}


@router.get(
    "/admin/api/packages/{name}/installations",
    dependencies=[Depends(_require_admin)],
)
async def list_package_installations(name: str):
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    installs = await database.get_installations_for_package(name)
    summary = await database.get_agent_installation_summary(name)
    return {"installations": installs, "summary": summary}


async def resolve_target_version(pkg: dict) -> str | None:
    """Ziel-Version eines Pakets: version_pin > catalog-latest (winget) >
    aktuelle Custom/Plugin-Version > dominante fleet-available_version.
    Single source of truth — wird vom staged-overview, list_package_agents,
    start_rollout und _rollout_auto_start_tick gleichermassen genutzt."""
    name = pkg["name"]
    ptype = pkg.get("type") or "choco"
    target = pkg.get("version_pin")
    if target:
        return target
    if ptype == "winget":
        try:
            details = await winget_catalog.get_details(name)
            if details and details.get("latest_version"):
                return details["latest_version"]
        except Exception:
            pass
        fleet = await database.get_agents_with_winget_package(name)
        avs = [r.get("available_version") for r in fleet if r.get("available_version")]
        if avs:
            return winget_catalog.latest_version(avs)
        return None
    if ptype == "choco":
        fleet = await database.get_agents_with_choco_package(name)
        avs = [r.get("available_version") for r in fleet if r.get("available_version")]
        if avs:
            return winget_catalog.latest_version(avs)
        return None
    # custom + plugin: aktuelle Version aus package_versions
    cv_id = pkg.get("current_version_id")
    if cv_id:
        cv = await database.get_package_version(cv_id)
        if cv:
            return cv.get("version_label")
    return None


@router.get(
    "/admin/api/packages/{name}/agents",
    dependencies=[Depends(_require_admin)],
)
async def list_package_agents(
    name: str,
    q: str = "",
    outdated_only: bool = False,
):
    """
    Universelle Paket-Detail-Sicht: auf welchen Agents ist dieses Paket
    installiert. Dispatched nach packages.type:

      - winget: agent_winget_state (winget_id = name)
      - choco:  agent_choco_state (choco_name = name)
      - custom: agent_installations + package_versions für version-label,
                current-version-vergleich für outdated-flag

    Pro Eintrag: agent_id, hostname, last_seen (online-state ableitbar),
    installed_version, available_version (nur winget/choco), outdated
    (nur custom — ob die installierte Version unter der current liegt).

    Filter:
      q             - Substring auf hostname oder agent_id
      outdated_only - nur Agents mit outdated==True
    """
    if not _PKG_NAME_RE.fullmatch(name) and not _WINGET_ID_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    ptype = pkg.get("type") or "choco"
    needle = (q or "").strip().lower()

    target_version = await resolve_target_version(pkg)
    pin_ver = (pkg.get("version_pin") or "").strip()

    agents: list[dict] = []
    def _needs_downgrade(installed: str | None) -> bool:
        # Downgrade nur wenn ein version_pin gesetzt ist UND installiert > pin.
        return bool(pin_ver) and bool(installed) and winget_catalog.is_outdated(pin_ver, installed)
    def _outdated(installed: str | None, available: str | None) -> bool:
        # Outdated wenn winget-/choco-scan ein Update meldet, ODER wenn
        # installed gegen target_version semver-kleiner ist. Letzteres
        # faengt Faelle ab wo per-agent-scan nichts findet (per-user-Install,
        # scope-Filter), das Paket aber tatsaechlich alt ist.
        if available:
            return True
        return winget_catalog.is_outdated(installed, target_version)

    if ptype == "winget":
        rows = await database.get_agents_with_winget_package(name)
        for r in rows:
            agents.append({
                "agent_id":          r["agent_id"],
                "hostname":          r["hostname"],
                "last_seen":         r["last_seen"],
                "ring":              r["ring"] or 3,
                "logged_in_user":    r.get("logged_in_user"),
                "installed_version": r["installed_version"],
                "available_version": r["available_version"],
                "scanned_at":        r["scanned_at"],
                "outdated":          _outdated(r["installed_version"], r["available_version"]),
                "needs_downgrade":   _needs_downgrade(r["installed_version"]),
            })
    elif ptype == "choco":
        rows = await database.get_agents_with_choco_package(name)
        for r in rows:
            agents.append({
                "agent_id":          r["agent_id"],
                "hostname":          r["hostname"],
                "last_seen":         r["last_seen"],
                "ring":              r["ring"] or 3,
                "logged_in_user":    r.get("logged_in_user"),
                "installed_version": r["installed_version"],
                "available_version": r["available_version"],
                "scanned_at":        r["scanned_at"],
                "outdated":          _outdated(r["installed_version"], r["available_version"]),
                "needs_downgrade":   _needs_downgrade(r["installed_version"]),
            })
    else:
        # custom: Zwei Quellen zusammenfuehren:
        #   1) agent_installations — Softshelf-tracked Installs (mit
        #      version_id + outdated-Flag gegen current_version_id)
        #   2) Tactical-Software-Scan pro Agent + detection_name-Match —
        #      erwischt pre-existing Installs die NICHT via Softshelf kamen
        rows = await database.get_installations_for_package(name)
        tracked_ids: set[str] = set()
        for r in rows:
            agents.append({
                "agent_id":          r["agent_id"],
                "hostname":          r["hostname"],
                "last_seen":         r["last_seen"],
                "ring":              r.get("ring") or 3,
                "logged_in_user":    r.get("logged_in_user"),
                "installed_version": r.get("version_label"),
                "available_version": None,
                "scanned_at":        r.get("installed_at"),
                "outdated":          bool(r.get("outdated")),
                "source":            "tracked",
            })
            tracked_ids.add(r["agent_id"])

        # Tactical-Scan fuer alle anderen aktiven Agents parallel abrufen.
        # Match via detection_name (fallback display_name). Nur Agents mit
        # last_seen in den letzten 30 Tagen — sonst zu viele dead-Calls.
        detection_needle = (
            (pkg.get("detection_name") or pkg.get("display_name") or name)
            .lower().strip()
        )
        if detection_needle:
            from datetime import datetime, timezone, timedelta
            all_agents = await database.get_agents()
            cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec='seconds')
            candidates = [
                a for a in all_agents
                if not a.get("banned")
                and a["agent_id"] not in tracked_ids
                and (a.get("last_seen") or "") >= cutoff
            ]

            import asyncio
            sem = asyncio.Semaphore(8)  # max 8 parallele Tactical-Calls
            tactical = get_rmm_client()

            async def _scan_one(agent: dict):
                async with sem:
                    try:
                        sw = await tactical.get_installed_software(agent["agent_id"])
                    except Exception:
                        return None
                for item in sw or []:
                    iname = (item.get("name") or "").lower()
                    if not iname:
                        continue
                    if detection_needle in iname or iname in detection_needle:
                        return {
                            "agent_id":          agent["agent_id"],
                            "hostname":          agent.get("hostname"),
                            "last_seen":         agent.get("last_seen"),
                            "ring":              agent.get("ring") or 3,
                            "logged_in_user":    agent.get("logged_in_user"),
                            "installed_version": item.get("version") or None,
                            "available_version": None,
                            "scanned_at":        None,
                            "outdated":          False,  # unbekannt — kein version-id-tracking
                            "source":            "tactical",
                        }
                return None

            results = await asyncio.gather(
                *(_scan_one(a) for a in candidates), return_exceptions=True
            )
            for r in results:
                if isinstance(r, dict):
                    agents.append(r)

    # Letzte action_log-Eintraege pro Agent fuer dieses Paket dazu — zeigt
    # im Detail ob/wie ein laufender Rollout den jeweiligen Agent erreicht
    # hat (pending / running / success / error).
    last_actions = await database.get_latest_action_per_agent(name)
    for a in agents:
        la = last_actions.get(a["agent_id"])
        if la:
            a["last_action"] = {
                "id":            la["id"],
                "action":        la["action"],
                "status":        la["status"],
                "exit_code":     la["exit_code"],
                "error_summary": la["error_summary"],
                "created_at":    la["created_at"],
                "completed_at":  la["completed_at"],
            }

    total_all = len(agents)
    if needle:
        agents = [
            a for a in agents
            if needle in (a.get("hostname") or "").lower()
            or needle in (a.get("agent_id") or "").lower()
        ]
    if outdated_only:
        agents = [a for a in agents if a.get("outdated")]

    return {
        "package": {
            "name":           name,
            "display_name":   pkg.get("display_name"),
            "type":           ptype,
            "category":       pkg.get("category"),
            "target_version": target_version,
        },
        "total":          total_all,
        "total_filtered": len(agents),
        "agents":         agents,
    }


@router.post(
    "/admin/api/packages/{name}/push-update",
    dependencies=[Depends(_require_admin)],
)
async def push_update(name: str, stage: str = "all"):
    """
    Triggert ein Update auf allen Agents die das Paket outdated haben.

    Pro Paket-Typ:
      - custom: Reinstall der current-Version auf allen NICHT-current Agents
      - winget: upgrade auf allen Agents wo agent_winget_state.available_version
                gesetzt ist
      - choco:  upgrade (choco install aktualisiert ein installiertes Paket
                nicht) auf allen Agents wo agent_choco_state.available_version
                gesetzt ist

    Geht durch den shared dispatch_install_for_agent/upgrade-Helper, damit
    scope, version-pin und soft-error-detection konsistent bleiben.
    """
    from routes.install import dispatch_upgrade_for_agent, _build_install_command, _deliver_command_bg, _build_script_and_bootstrap, _generate_job_id

    # Namens-Check ist fuer winget looser als fuer choco/custom
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    ptype = pkg.get("type") or "choco"
    if ptype != "winget" and not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungueltiger Paketname")
    if ptype == "winget" and not _WINGET_ID_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungueltige winget-ID")

    _check_stage(stage)
    _enforce_staged_guard(pkg, stage)

    # Agent-Filter gemaess stage: bauen wir ein Set von agent_ids
    # damit wir den outdated-Filter gegen-schneiden koennen.
    allowed_agents = {a["agent_id"] for a in
                      await database.get_agents_by_ring(_stage_to_ring_filter(stage))}

    if ptype == "plugin":
        if not pkg.get("sha256"):
            raise HTTPException(status_code=400, detail="Plugin hat keine Datei")
        outdated = await database.get_outdated_plugin_agents(name)
        outdated = [a for a in outdated if a["agent_id"] in allowed_agents]
        if not outdated:
            return {"ok": True, "dispatched": 0, "message": "Keine outdated Agents in dieser Stage."}
        dispatched = 0
        failed: list[str] = []
        for ag in outdated:
            try:
                await dispatch_upgrade_for_agent(ag["agent_id"], ag.get("hostname") or "", pkg, triggered_by="bulk:push-update")
                dispatched += 1
            except Exception as e:
                failed.append(f"{ag.get('hostname')}: {e}")
        return {"ok": True, "dispatched": dispatched,
                "outdated": len(outdated), "failed": failed}

    if ptype == "extension":
        if not pkg.get("ext_id"):
            raise HTTPException(status_code=400, detail="Extension ohne ext_id")
        outdated = await database.get_outdated_extension_agents(name)
        outdated = [a for a in outdated if a["agent_id"] in allowed_agents]
        if not outdated:
            return {"ok": True, "dispatched": 0, "message": "Keine outdated Agents in dieser Stage (Browser auto-updaten ohnehin)."}
        dispatched = 0
        failed: list[str] = []
        for ag in outdated:
            try:
                await dispatch_upgrade_for_agent(ag["agent_id"], ag.get("hostname") or "", pkg, triggered_by="bulk:push-update")
                dispatched += 1
            except Exception as e:
                failed.append(f"{ag.get('hostname')}: {e}")
        return {"ok": True, "dispatched": dispatched,
                "outdated": len(outdated), "failed": failed}

    if ptype == "custom":
        if not pkg.get("sha256"):
            raise HTTPException(status_code=400, detail="Paket hat keine aktive Version")

        outdated = await database.get_outdated_agents_for_package(name)
        outdated = [a for a in outdated if a["agent_id"] in allowed_agents]
        if not outdated:
            return {"ok": True, "dispatched": 0, "message": "Keine outdated Agents in dieser Stage."}

        # Ueber den Shared-Helper wie alle anderen Typen — der manuelle
        # Dispatch hier hatte Dedup (has_pending_action), run_as_user und
        # triggered_by umgangen: Doppelklick = Doppel-Install auf dem Agent.
        dispatched = 0
        failed: list[str] = []
        for ag in outdated:
            try:
                await dispatch_upgrade_for_agent(
                    ag["agent_id"], ag.get("hostname") or "", pkg,
                    triggered_by="bulk:push-update",
                )
                dispatched += 1
            except Exception as e:
                failed.append(f"{ag.get('hostname')}: {e}")
        return {"ok": True, "dispatched": dispatched,
                "outdated": len(outdated), "failed": failed}

    # winget / choco: dieselbe generische Logik, nur andere Source-Tabelle
    if ptype == "winget":
        raw = await database.get_agents_with_winget_package(name)
    else:
        raw = await database.get_agents_with_choco_package(name)

    outdated_agents = [r for r in raw if r.get("available_version")
                       and r["agent_id"] in allowed_agents]
    if not outdated_agents:
        return {"ok": True, "dispatched": 0, "message": "Keine outdated Agents in dieser Stage."}

    dispatched = 0
    failed: list[str] = []
    for ag in outdated_agents:
        try:
            await dispatch_upgrade_for_agent(ag["agent_id"], ag.get("hostname") or "", pkg, triggered_by="bulk:push-update")
            dispatched += 1
        except Exception as e:
            failed.append(f"{ag.get('hostname')}: {e}")
    return {"ok": True, "dispatched": dispatched,
            "outdated": len(outdated_agents), "failed": failed}


# ── Scheduled Jobs (Maintenance-Windows) ───────────────────────────────────
#
# Admin legt Jobs an (run_at + action). APScheduler laeuft in main.py und
# checkt alle 60s pending Jobs deren run_at <= now ist und fuehrt sie aus.
# Einfacher als per-job DateTrigger registrieren und wieder aufraumen.
#
# Unterstuetzte action_type:
#   "push_update":    {"package_name": X, "stage": "all|ring1|..."}
#   "update_all":     {"package_name": X, "stage": "..."}
#   "bulk_distribution": {"package_names": [...], "action": "push_update|uninstall_all", "stage": "..."}
#   "compliance_fix": {"stage": "..."}

_VALID_JOB_ACTIONS = {
    "push_update", "update_all", "bulk_distribution", "compliance_fix",
}


class ScheduledJobCreateBody(BaseModel):
    run_at: str          # ISO 8601 datetime (UTC)
    action_type: str
    action_params: dict
    description: str = Field(default="", max_length=200)

    @field_validator("action_type")
    @classmethod
    def _check_action(cls, v: str) -> str:
        if v not in _VALID_JOB_ACTIONS:
            raise ValueError(f"action_type muss eine von {sorted(_VALID_JOB_ACTIONS)} sein")
        return v

    @field_validator("run_at")
    @classmethod
    def _check_time(cls, v: str) -> str:
        try:
            from datetime import datetime
            datetime.fromisoformat(v.replace("Z", "+00:00"))
        except Exception:
            raise ValueError("run_at muss ISO 8601 datetime sein")
        return v

    @field_validator("action_params")
    @classmethod
    def _check_params(cls, v: dict) -> dict:
        # Hartes Limit fuer DoS-Schutz: kein Array > 500, kein String > 500
        names = v.get("package_names")
        if names is not None:
            if not isinstance(names, list):
                raise ValueError("package_names muss eine Liste sein")
            if len(names) > 500:
                raise ValueError("package_names max 500")
            for n in names:
                if not isinstance(n, str) or len(n) > 200:
                    raise ValueError("package_name-Eintrag ungueltig")
        pn = v.get("package_name")
        if pn is not None and (not isinstance(pn, str) or len(pn) > 200):
            raise ValueError("package_name ungueltig")
        stage = v.get("stage")
        if stage is not None and stage not in _VALID_STAGES:
            raise ValueError(f"stage ungueltig")
        action = v.get("action")
        if action is not None and action not in ("push_update", "uninstall_all"):
            raise ValueError("action ungueltig")
        return v


async def execute_scheduled_job(job: dict) -> dict:
    """Fuehrt einen scheduled Job aus. Wird von APScheduler-Tick oder manuell
    gerufen. Returns result dict."""
    import json as _json
    from routes.install import dispatch_install_for_agent, dispatch_upgrade_for_agent, dispatch_uninstall_for_agent

    try:
        params = _json.loads(job["action_params"])
    except Exception:
        return {"ok": False, "error": "Ungueltige action_params"}

    action_type = job["action_type"]
    stage = params.get("stage", "all")
    if stage not in _VALID_STAGES:
        return {"ok": False, "error": f"Invalid stage: {stage}"}

    allowed_agents = {a["agent_id"] for a in
                      await database.get_agents_by_ring(_stage_to_ring_filter(stage))}
    dispatched = 0
    errors: list[str] = []

    try:
        if action_type in ("push_update", "update_all"):
            pkg = await database.get_package(params.get("package_name"))
            if not pkg:
                return {"ok": False, "error": "Paket nicht gefunden"}
            ptype = pkg.get("type") or "choco"
            if ptype == "winget":
                raw = await database.get_agents_with_winget_package(pkg["name"])
            elif ptype == "choco":
                raw = await database.get_agents_with_choco_package(pkg["name"])
            else:
                raw = []
            targets = [r for r in raw if r.get("available_version") and r["agent_id"] in allowed_agents]
            for ag in targets:
                try:
                    await dispatch_upgrade_for_agent(ag["agent_id"], ag.get("hostname") or "", pkg, triggered_by=f"scheduled:{job.get('id')}")
                    dispatched += 1
                except Exception as e:
                    errors.append(f"{ag.get('hostname')}: {e}")
        elif action_type == "bulk_distribution":
            bulk_action = params.get("action", "push_update")
            pkg_names = params.get("package_names") or []
            if not isinstance(pkg_names, list):
                return {"ok": False, "error": "package_names muss Liste sein"}
            for pkg_name in pkg_names:
                if not isinstance(pkg_name, str):
                    continue
                pkg = await database.get_package(pkg_name)
                if not pkg:
                    continue
                ptype = pkg.get("type") or "choco"
                if ptype == "winget":
                    raw = await database.get_agents_with_winget_package(pkg_name)
                elif ptype == "choco":
                    raw = await database.get_agents_with_choco_package(pkg_name)
                else:
                    raw = await database.get_installations_for_package(pkg_name)
                if bulk_action == "push_update":
                    targets = [a for a in raw if a.get("available_version") or a.get("outdated")]
                else:
                    targets = raw
                targets = [a for a in targets if a["agent_id"] in allowed_agents]
                for ag in targets:
                    try:
                        if bulk_action == "push_update":
                            await dispatch_upgrade_for_agent(ag["agent_id"], ag.get("hostname") or "", pkg, triggered_by=f"scheduled:{job.get('id')}")
                        else:
                            await dispatch_uninstall_for_agent(ag["agent_id"], ag.get("hostname") or "", pkg, triggered_by=f"scheduled:{job.get('id')}")
                        dispatched += 1
                    except Exception as e:
                        errors.append(f"{ag.get('hostname')}/{pkg_name}: {e}")
        elif action_type == "compliance_fix":
            overview = await database.get_compliance_overview()
            for p in overview["required_packages"]:
                pkg = await database.get_package(p["name"])
                if not pkg:
                    continue
                if pkg.get("staged_rollout") and stage == "all":
                    continue
                for miss in p["missing"]:
                    if miss["agent_id"] not in allowed_agents:
                        continue
                    try:
                        await dispatch_install_for_agent(
                            miss["agent_id"], miss.get("hostname") or "", pkg,
                            queue_if_offline=True,
                            triggered_by=f"scheduled:{job.get('id')}",
                        )
                        dispatched += 1
                    except Exception as e:
                        errors.append(f"{miss.get('hostname')}/{p['name']}: {e}")
    except Exception as e:
        logger.exception("scheduled job execution crashed: %s", e)
        return {"ok": False, "error": str(e)[:300]}

    return {
        "ok": True,
        "dispatched": dispatched,
        "errors": errors,
    }


@router.post("/admin/api/scheduled", dependencies=[Depends(_require_admin)])
async def create_scheduled(body: ScheduledJobCreateBody, user: dict = Depends(_require_admin)):
    job_id = await database.create_scheduled_job(
        run_at=body.run_at,
        action_type=body.action_type,
        action_params=body.action_params,
        description=body.description,
        created_by=user.get("user_id"),
    )
    job = await database.get_scheduled_job(job_id)
    return {"ok": True, "job": job}


@router.get("/admin/api/scheduled", dependencies=[Depends(_require_admin)])
async def list_scheduled(status: str | None = None):
    if status and status not in ("pending", "done", "cancelled", "failed"):
        raise HTTPException(status_code=400, detail="Ungueltiger status")
    return {"jobs": await database.list_scheduled_jobs(status=status, limit=200)}


@router.delete("/admin/api/scheduled/{job_id}", dependencies=[Depends(_require_admin)])
async def cancel_scheduled(job_id: int):
    await database.cancel_scheduled_job(job_id)
    return {"ok": True}


# ── Rollouts (phased rollout state machine) ─────────────────────────────────
#
# Konzept: Admin startet „Rollout" fuer ein Paket — erste Phase geht an Ring 1
# (Canary). Admin pruft Fehler, klickt „Weiter" fuer Phase 2 (Pilot), dann
# Phase 3 (Produktion). Bei Fehler: „Abbrechen" stoppt.
#
# Phase -> Stage-Mapping:
#   1 -> ring1 (Canary)
#   2 -> ring2 (Pilot)
#   3 -> prod  (Rest, nicht-Test-Ringe)
#
# Kein Auto-Advance — Admin muss manuell weiterklicken, damit Fehlerpruefung
# immer zwischen den Phasen moeglich ist.

_PHASE_TO_STAGE = {1: "ring1", 2: "ring2", 3: "prod"}


class StartRolloutBody(BaseModel):
    action: str = "push_update"

    @field_validator("action")
    @classmethod
    def _check_action(cls, v: str) -> str:
        if v not in ("push_update",):
            raise ValueError("action muss 'push_update' sein")
        return v


async def _dispatch_rollout_phase(
    pkg: dict, phase: int, target_version: str | None = None,
) -> dict:
    """Dispatched die aktuelle Phase eines Rollouts an die passenden Agents.

    target_version = die beim Rollout-Start eingefrorene Version. Zwei Jobs:
    1. Target-Auswahl mit demselben Praedikat wie der Auto-Start-Tick
       (available_version ODER is_outdated gegen target) — sonst startet der
       Tick Rollouts fuer Agents, die der Dispatch nie targeted (endlose
       leere Rollouts bei per-user-Installs).
    2. Als version_pin durchreichen — sonst installiert Phase 3 was auch
       immer der Catalog GERADE als latest hat, nicht was Ring 1 bekam.
    """
    from routes.install import dispatch_install_for_agent, dispatch_upgrade_for_agent
    stage = _PHASE_TO_STAGE.get(phase)
    if not stage:
        return {"dispatched": 0, "failed": []}
    ptype = pkg.get("type") or "choco"
    allowed = {a["agent_id"] for a in
               await database.get_agents_by_ring(_stage_to_ring_filter(stage))}
    # Fleet: nur outdated + in allowed ring
    if ptype == "winget":
        raw = await database.get_agents_with_winget_package(pkg["name"])
    elif ptype == "choco":
        raw = await database.get_agents_with_choco_package(pkg["name"])
    else:
        raw = []  # custom hat eigenen push-update-Pfad, kein Rollout-Support
    targets = [
        r for r in raw
        if r["agent_id"] in allowed
        and (
            r.get("available_version")
            or (target_version
                and winget_catalog.is_outdated(r.get("installed_version"), target_version))
        )
    ]
    dispatched = 0
    failed: list[str] = []
    for ag in targets:
        try:
            await dispatch_upgrade_for_agent(
                ag["agent_id"], ag.get("hostname") or "", pkg,
                version_pin=target_version,
                triggered_by=f"rollout:phase{phase}",
            )
            dispatched += 1
        except Exception as e:
            failed.append(f"{ag.get('hostname')}: {e}")
    return {"dispatched": dispatched, "failed": failed, "stage": stage}


@router.post("/admin/api/packages/{name}/rollouts", dependencies=[Depends(_require_admin)])
async def start_rollout(name: str, body: StartRolloutBody, user: dict = Depends(_require_admin)):
    """Startet einen phased rollout fuer ein Paket. Dispatched sofort Phase 1."""
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    target_version = await resolve_target_version(pkg)
    try:
        rollout_id = await database.create_rollout(
            package_name=name,
            display_name=pkg.get("display_name") or name,
            action=body.action,
            created_by=user.get("user_id"),
            target_version=target_version,
        )
    except database.ActiveRolloutExists:
        raise HTTPException(
            status_code=409,
            detail="Fuer dieses Paket laeuft bereits ein Rollout — bitte abbrechen oder abwarten.",
        )
    result = await _dispatch_rollout_phase(pkg, 1, target_version)
    return {"ok": True, "rollout_id": rollout_id, "phase": 1, **result}


@router.post("/admin/api/rollouts/{rollout_id}/advance", dependencies=[Depends(_require_admin)])
async def advance_rollout_endpoint(rollout_id: int):
    from datetime import datetime, timezone
    rollout = await database.get_rollout(rollout_id)
    if not rollout:
        raise HTTPException(status_code=404, detail="Rollout nicht gefunden")
    if rollout["status"] != "active":
        raise HTTPException(status_code=400, detail=f"Rollout ist nicht aktiv ({rollout['status']})")
    pkg = await database.get_package(rollout["package_name"])
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht mehr vorhanden")
    # advance persistiert zuerst die aktuelle Phase als "durchlaufen", dann
    # dispatched die NEUE Phase. Compare-and-swap gegen rollout["current_phase"]
    # damit zwei parallele Klicks nicht doppelt advancen.
    updated = await database.advance_rollout(
        rollout_id,
        {"at": datetime.now(timezone.utc).isoformat(timespec='seconds')},
        expected_phase=rollout["current_phase"],
    )
    if not updated:
        raise HTTPException(
            status_code=409,
            detail="Rollout wurde inzwischen geaendert — bitte Ansicht neu laden.",
        )
    if updated["status"] == "done":
        return {"ok": True, "rollout": updated, "dispatched": 0, "message": "Rollout abgeschlossen"}
    result = await _dispatch_rollout_phase(
        pkg, updated["current_phase"], rollout.get("target_version"),
    )
    return {"ok": True, "rollout": updated, **result}


@router.post("/admin/api/rollouts/{rollout_id}/cancel", dependencies=[Depends(_require_admin)])
async def cancel_rollout_endpoint(rollout_id: int):
    """Cancelt den Rollout. Wenn das Paket auto_advance=1 hat: schaltet
    auto_advance automatisch aus — sonst wuerde der naechste auto-start-Tick
    sofort einen neuen Rollout anlegen (Loop)."""
    rollout = await database.get_rollout(rollout_id)
    await database.cancel_rollout(rollout_id)
    if rollout:
        pkg = await database.get_package(rollout["package_name"])
        if pkg and pkg.get("auto_advance"):
            await database.update_package_auto_advance(pkg["name"], False)
    return {"ok": True}


@router.post("/admin/api/rollouts/{rollout_id}/pause-auto",
             dependencies=[Depends(_require_admin)])
async def pause_auto_rollout(rollout_id: int):
    """Pausiert Auto-Advance fuer den laufenden Rollout: setzt das Paket-
    Flag auto_advance=0. Rollout bleibt aktiv, Admin kann dann manuell
    'Weiter' klicken. Kein Cancel."""
    rollout = await database.get_rollout(rollout_id)
    if not rollout:
        raise HTTPException(status_code=404, detail="Rollout nicht gefunden")
    pkg = await database.get_package(rollout["package_name"])
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    await database.update_package_auto_advance(pkg["name"], False)
    return {"ok": True}


@router.get("/admin/api/packages/{name}/rollouts",
            dependencies=[Depends(_require_admin)])
async def list_package_rollouts(name: str):
    """Alle Rollouts eines Pakets (Historie) — neueste zuerst."""
    import json as _json
    rows = await database.list_rollouts_for_package(name, limit=50)
    for r in rows:
        try:
            r["phase_history_parsed"] = _json.loads(r.get("phase_history") or "[]")
        except Exception:
            r["phase_history_parsed"] = []
    return {"rollouts": rows}


@router.get("/admin/api/rollouts", dependencies=[Depends(_require_admin)])
async def list_rollouts_endpoint(status: str | None = None):
    if status and status not in ("active", "done", "cancelled"):
        raise HTTPException(status_code=400, detail="Ungueltiger status")
    return {"rollouts": await database.list_rollouts(status=status, limit=100)}


@router.get("/admin/api/rollouts/staged-overview", dependencies=[Depends(_require_admin)])
async def get_staged_overview():
    """Aggregierte Sicht aller staged Pakete mit pro-Paket Rollout-Status.

    Liefert pro Paket:
      - status: 'running' | 'ready' | 'done' | 'never'
      - target_version + dominante alte installed_version (fuer Diff)
      - phases[1..3]: Ring-Stats (total, on_target, on_old, missing)
      - active_rollout (wenn status=running) inkl. phase_history
      - last_done_rollout (wenn vorhanden)
      - error_count (offene Fehler fuer dieses Paket)
      - auto_advance Flag des Pakets
    """
    import json as _json

    all_pkgs = await database.get_packages()
    staged = [p for p in all_pkgs if p.get("staged_rollout")]
    if not staged:
        return {"packages": [], "ring_labels": {
            1: (await runtime_value("rollout_ring1_label")) or "Canary",
            2: (await runtime_value("rollout_ring2_label")) or "Pilot",
            3: (await runtime_value("rollout_ring3_label")) or "Produktion",
        }}

    active_rollouts = await database.get_active_rollout_phases()
    latest_rollouts = await database.get_rollout_latest_per_package()
    error_counts = await database.get_package_error_counts()

    # Vollstaendige aktive Rollout-Rows einmal holen und auf Paket-Namen indexieren
    active_rollout_rows_list = await database.list_rollouts(status="active", limit=500)
    active_rollout_rows: dict[str, dict] = {}
    for r in active_rollout_rows_list:
        try:
            r["phase_history_parsed"] = _json.loads(r.get("phase_history") or "[]")
        except Exception:
            r["phase_history_parsed"] = []
        active_rollout_rows[r["package_name"]] = r

    labels = {
        1: (await runtime_value("rollout_ring1_label")) or "Canary",
        2: (await runtime_value("rollout_ring2_label")) or "Pilot",
        3: (await runtime_value("rollout_ring3_label")) or "Produktion",
    }

    out = []
    for pkg in staged:
        name = pkg["name"]
        ptype = pkg.get("type") or "choco"

        target_version = await resolve_target_version(pkg)

        # Per-Ring Version-Split
        split = await database.get_package_agents_version_split(name, ptype, target_version)

        # Dominante Versionen im Fleet berechnen:
        # - current_installed_version: haeufigste installed_version (any)
        # - old_installed_version:     haeufigste installed_version != target (fuer Diff)
        all_vers_counter: dict[str, int] = {}
        old_vers_counter: dict[str, int] = {}
        for ring in (1, 2, 3):
            for a in split[ring]["agents"]:
                iv = a.get("installed_version")
                if not iv:
                    continue
                all_vers_counter[iv] = all_vers_counter.get(iv, 0) + 1
                if not winget_catalog.versions_equivalent(iv, target_version):
                    old_vers_counter[iv] = old_vers_counter.get(iv, 0) + 1
        current_installed_version = max(all_vers_counter, key=all_vers_counter.get) if all_vers_counter else None
        installed_version = max(old_vers_counter, key=old_vers_counter.get) if old_vers_counter else None

        # Hat mindestens ein Agent (ungeblocked) das Update noch nicht?
        has_updates = any(
            split[phase]["on_old"] > 0 for phase in (1, 2, 3)
        )

        # Status bestimmen
        active_phase = active_rollouts.get(name)
        last = latest_rollouts.get(name)
        active_rollout = active_rollout_rows.get(name)
        if active_phase is not None:
            status = "running"
        elif has_updates:
            status = "ready"      # Updates verfuegbar, kein aktiver Rollout
        elif last and last["status"] == "done":
            status = "done"       # Zuletzt erfolgreich ausgerollt, keine neuen Updates
        else:
            status = "idle"       # Staged-Flag gesetzt aber keine Updates, nie ausgerollt

        # Phase-Status pro Phase ableiten
        def _phase_status(phase: int) -> str:
            if active_phase is None:
                return "pending"
            if phase < active_phase:
                return "done"
            if phase == active_phase:
                return "active"
            return "pending"

        phases_out = []
        for phase in (1, 2, 3):
            s = split[phase]
            phases_out.append({
                "phase":     phase,
                "label":     labels[phase],
                "total":     s["total"],
                "on_target": s["on_target"],
                "on_old":    s["on_old"],
                "missing":   s["missing"],
                "status":    _phase_status(phase),
            })

        out.append({
            "name":                      name,
            "display_name":              pkg.get("display_name") or name,
            "type":                      ptype,
            "winget_publisher":          pkg.get("winget_publisher"),
            "auto_advance":              bool(pkg.get("auto_advance")),
            "status":                    status,
            "target_version":            target_version,
            "installed_version":         installed_version,
            "current_installed_version": current_installed_version,
            "phases":                    phases_out,
            "active_rollout":            active_rollout,
            "last_rollout":              last,
            "error_count":               error_counts.get(name, 0),
        })

    # Sort: running first, then ready (updates avail), dann done, dann idle
    status_order = {"running": 0, "ready": 1, "done": 2, "idle": 3}
    out.sort(key=lambda p: (status_order.get(p["status"], 4),
                            -(p.get("error_count") or 0),
                            p["display_name"].lower()))

    return {"packages": out, "ring_labels": labels}


@router.get("/admin/api/rollouts/ring-overview", dependencies=[Depends(_require_admin)])
async def get_ring_overview_endpoint():
    """Pro Ring: Agents-Liste + Labels aus Settings."""
    labels = {
        1: (await runtime_value("rollout_ring1_label")) or "Canary",
        2: (await runtime_value("rollout_ring2_label")) or "Pilot",
        3: (await runtime_value("rollout_ring3_label")) or "Produktion",
    }
    rings = await database.get_ring_overview()
    for r in rings:
        r["label"] = labels.get(r["ring"], f"Ring {r['ring']}")
        r["is_prod"] = (r["ring"] == 3)
    return {"rings": rings, "labels": labels}


@router.get("/admin/api/rollouts/settings", dependencies=[Depends(_require_admin)])
async def get_rollout_settings():
    """Rollout-Policy + Ring-Labels als Key-Value-Map."""
    keys = (
        "rollout_ring1_label", "rollout_ring2_label", "rollout_ring3_label",
        "rollout_default_staged",
        "rollout_auto_advance_enabled",
        "rollout_auto_advance_hours_1_to_2",
        "rollout_auto_advance_hours_2_to_3",
        "rollout_max_error_pct",
    )
    out = {}
    for k in keys:
        out[k] = await runtime_value(k) or (RUNTIME_KEYS.get(k, {}).get("default") or "")
    return out


class BulkDistBody(BaseModel):
    package_names: list[str] = Field(min_length=1, max_length=500)
    action: str  # "push_update" | "uninstall_all"
    stage: str = "all"

    @field_validator("action")
    @classmethod
    def _check_action(cls, v: str) -> str:
        if v not in ("push_update", "uninstall_all"):
            raise ValueError("action muss push_update oder uninstall_all sein")
        return v

    @field_validator("stage")
    @classmethod
    def _check_stage_v(cls, v: str) -> str:
        if v not in _VALID_STAGES:
            raise ValueError(f"stage ungueltig. Erlaubt: {sorted(_VALID_STAGES)}")
        return v


@router.post("/admin/api/distributions/bulk", dependencies=[Depends(_require_admin)])
async def bulk_distribution_action(body: BulkDistBody):
    """Bulk-Action ueber mehrere Pakete in einem Rutsch.

    action='push_update': fuer jedes Paket ein push-update (Update auf allen
    outdated Agents) — nutzt den bestehenden pro-Paket push-update Pfad.

    action='uninstall_all': deinstalliert das Paket auf allen Agents die
    es installiert haben. Hart, nur mit Confirm-Modal im UI.

    Returns: {per_package: [{name, dispatched, outdated, failed}]}
    """
    from routes.install import dispatch_upgrade_for_agent, dispatch_uninstall_for_agent

    per_package: list[dict] = []
    total_dispatched = 0

    allowed_agents = {a["agent_id"] for a in
                      await database.get_agents_by_ring(_stage_to_ring_filter(body.stage))}

    for name in body.package_names:
        pkg = await database.get_package(name)
        if not pkg:
            per_package.append({"name": name, "error": "Paket nicht gefunden"})
            continue
        try:
            _enforce_staged_guard(pkg, body.stage)
        except HTTPException as e:
            per_package.append({"name": name, "error": e.detail})
            continue
        ptype = pkg.get("type") or "choco"

        # Agents sammeln je nach Typ
        if ptype == "winget":
            raw = await database.get_agents_with_winget_package(name)
        elif ptype == "choco":
            raw = await database.get_agents_with_choco_package(name)
        else:
            raw = await database.get_installations_for_package(name)

        if body.action == "push_update":
            # Nur outdated Agents
            if ptype == "custom":
                affected = [a for a in raw if a.get("outdated")]
            else:
                affected = [a for a in raw if a.get("available_version")]
        else:  # uninstall_all
            affected = raw

        # Ring-Filter anwenden
        affected = [a for a in affected if a["agent_id"] in allowed_agents]

        dispatched = 0
        failed: list[str] = []
        for ag in affected:
            try:
                if body.action == "push_update":
                    await dispatch_upgrade_for_agent(
                        ag["agent_id"], ag.get("hostname") or "", pkg,
                        triggered_by="bulk:distribution",
                    )
                else:
                    await dispatch_uninstall_for_agent(
                        ag["agent_id"], ag.get("hostname") or "", pkg,
                        triggered_by="bulk:distribution",
                    )
                dispatched += 1
            except Exception as e:
                failed.append(f"{ag.get('hostname')}: {e}")

        total_dispatched += dispatched
        per_package.append({
            "name":       name,
            "dispatched": dispatched,
            "total":      len(affected),
            "failed":     failed,
        })

    return {
        "ok":               True,
        "total_dispatched": total_dispatched,
        "per_package":      per_package,
    }


# ── Agents ────────────────────────────────────────────────────────────────────

class PackageRequiredBody(BaseModel):
    required: bool


class PackageNotesBody(BaseModel):
    notes: str = Field(default="", max_length=2000)


class PackageStagedBody(BaseModel):
    staged: bool


class PackageHiddenBody(BaseModel):
    # 0 = sichtbar, 1 = nur installiert, 2 = komplett ausgeblendet.
    # Backward-compat: bool (true = 1).
    hidden: int = Field(ge=0, le=2)


class PackageAutoAdvanceBody(BaseModel):
    auto: bool


class AgentRingBody(BaseModel):
    ring: int = Field(ge=1, le=3)  # 1=Canary, 2=Pilot, 3=Produktion


# Gueltige stage-Strings fuer Dispatch-Endpoints.
# - "all":   ohne Ring-Filter (Standard, unstaged)
# - "ring1": nur Ring 1 (Canary — kleinste Testgruppe)
# - "ring2": nur Ring 2 (Pilot)
# - "ring3": nur Ring 3
# - "rings": alle Test-Ringe zusammen (ring > 0)
# - "prod":  nur Produktions-Agents (ring = 0, nach Test-Phase)
_VALID_STAGES = {"all", "ring1", "ring2", "ring3", "rings", "prod"}


def _check_stage(stage: str) -> str:
    if stage not in _VALID_STAGES:
        raise HTTPException(
            status_code=400,
            detail=f"Ungueltige stage '{stage}'. Erlaubt: {sorted(_VALID_STAGES)}",
        )
    return stage


def _stage_to_ring_filter(stage: str) -> str | int:
    """Konvertiert stage-String zu get_agents_by_ring-Param."""
    if stage in ("all", "rings", "prod"):
        return stage
    # ring1..ring9 → int
    return int(stage.replace("ring", ""))


def _enforce_staged_guard(pkg: dict, stage: str):
    """Wenn Paket staged_rollout=1 hat, darf stage nicht 'all' sein.
    Admin muss explizit Phase waehlen damit nichts ausversehen fleet-wide geht."""
    if pkg.get("staged_rollout") and stage == "all":
        raise HTTPException(
            status_code=400,
            detail=(
                f"Paket '{pkg.get('name')}' ist staged — stage muss explizit "
                f"ring1/ring2/ring3/rings/prod sein. Starte mit ring1 (Canary)."
            ),
        )


@router.patch("/admin/api/packages/{name}/required", dependencies=[Depends(_require_admin)])
async def set_package_required(name: str, body: PackageRequiredBody):
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    await database.update_package_required(name, body.required)
    return {"ok": True, "required": body.required}


@router.patch("/admin/api/packages/{name}/staged", dependencies=[Depends(_require_admin)])
async def set_package_staged(name: str, body: PackageStagedBody):
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    await database.update_package_staged(name, body.staged)
    return {"ok": True, "staged": body.staged}


@router.patch("/admin/api/packages/{name}/hidden", dependencies=[Depends(_require_admin)])
async def set_package_hidden(name: str, body: PackageHiddenBody):
    """Pro Paket: im Kiosk-Client ausblenden (bleibt aber sichtbar sobald
    installiert, damit User es updaten/deinstallieren kann).
    Use-case: Admin-only Remote-Deploy-Software ohne Self-Service-Sicht."""
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    await database.update_package_hidden(name, body.hidden)
    return {"ok": True, "hidden": body.hidden}


@router.patch("/admin/api/packages/{name}/auto-advance", dependencies=[Depends(_require_admin)])
async def set_package_auto_advance(name: str, body: PackageAutoAdvanceBody):
    """Per-Paket Auto-Advance-Toggle fuer phased Rollouts. Nur Rollouts von
    Paketen mit auto_advance=1 werden vom APScheduler-Tick automatisch
    weitergeschaltet. Defaults off — explizites opt-in pro Paket."""
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    await database.update_package_auto_advance(name, body.auto)
    return {"ok": True, "auto_advance": body.auto}


@router.patch("/admin/api/agents/{agent_id}/ring", dependencies=[Depends(_require_admin)])
async def set_agent_ring_endpoint(agent_id: str, body: AgentRingBody):
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    agents = await database.get_agents()
    if not any(a["agent_id"] == agent_id for a in agents):
        raise HTTPException(status_code=404, detail="Agent nicht gefunden")
    await database.set_agent_ring(agent_id, body.ring)
    return {"ok": True, "ring": body.ring}


@router.patch("/admin/api/packages/{name}/notes", dependencies=[Depends(_require_admin)])
async def set_package_notes(name: str, body: PackageNotesBody):
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    await database.update_package_notes(name, body.notes)
    return {"ok": True}


class VersionPinBody(BaseModel):
    version: str = Field(default="", max_length=50)

    @field_validator("version")
    @classmethod
    def _check_v(cls, v: str) -> str:
        if v and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._\-+]{0,49}", v):
            raise ValueError("Ungueltige Version")
        return v


@router.patch("/admin/api/packages/{name}/version-pin", dependencies=[Depends(_require_admin)])
async def set_version_pin(name: str, body: VersionPinBody):
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    ptype = pkg.get("type") or "choco"
    if ptype not in ("winget", "choco"):
        raise HTTPException(status_code=400, detail="Version-Pin nur fuer winget/choco Pakete")
    await database.set_version_pin(name, body.version or None)
    return {"ok": True, "version": body.version or None}


# Legacy alias
@router.patch("/admin/api/winget/{name}/version-pin", dependencies=[Depends(_require_admin)])
async def set_winget_version_pin_legacy(name: str, body: VersionPinBody):
    return await set_version_pin(name, body)


@router.get("/admin/api/packages/{name}/available-versions", dependencies=[Depends(_require_admin)])
async def get_available_versions(name: str):
    """Verfuegbare Versionen fuer winget (aus Catalog) oder choco (aus Fleet-Scan)."""
    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    ptype = pkg.get("type") or "choco"
    if ptype == "winget":
        versions = await winget_catalog.get_versions(name)
        return {"type": "winget", "versions": versions[:50]}
    elif ptype == "choco":
        versions = await database.get_choco_known_versions(name)
        return {"type": "choco", "versions": versions}
    else:
        return {"type": ptype, "versions": []}


@router.get("/admin/api/compliance", dependencies=[Depends(_require_admin)])
async def get_compliance():
    """Compliance-Uebersicht: fuer jedes required-Paket welche Agents es haben,
    welche fehlen. Nutzt Tactical Software-Scan als primaere Quelle fuer
    Custom/Choco-Pakete statt nur interne Tracking-Tabellen."""
    overview = await database.get_compliance_overview()

    # Enrichment: fuer Pakete die auf detection_name matchen, den Tactical
    # Software-Scan pro Agent pruefen. Damit werden auch manuell/extern
    # installierte Pakete korrekt als "installiert" erkannt.
    required_with_detection = [
        p for p in overview["required_packages"]
        if p.get("missing") and p.get("type") in ("custom", "choco")
    ]
    if required_with_detection:
        # Pro Agent einmal Tactical-Scan holen (gecached fuer alle Pakete).
        # Parallel mit Semaphore statt seriell — N Agents x 200-500ms
        # Tactical-Latenz waren sonst mehrere Sekunden pro Aufruf des Compliance-Tabs.
        all_agents = await database.get_agents()
        tactical = get_rmm_client()
        agent_software_cache: dict[str, list[str]] = {}
        _sem = asyncio.Semaphore(8)

        async def _fetch_sw(aid: str):
            async with _sem:
                try:
                    sw = await tactical.get_installed_software(aid)
                    agent_software_cache[aid] = [
                        (s.get("name") or "").lower() for s in sw
                    ]
                except Exception:
                    agent_software_cache[aid] = []

        await asyncio.gather(
            *(_fetch_sw(a["agent_id"]) for a in all_agents),
            return_exceptions=True,
        )

        # Pakete mit detection_name gegen Tactical-Scan matchen
        for p in required_with_detection:
            pkg = await database.get_package(p["name"])
            if not pkg:
                continue
            det = (pkg.get("detection_name") or "").lower()
            choco_name = (pkg.get("name") or "").lower() if p["type"] == "choco" else ""
            if not det and not choco_name:
                continue
            still_missing = []
            for miss in p["missing"]:
                aid = miss["agent_id"]
                sw_names = agent_software_cache.get(aid, [])
                # Substring-Match wie in routes/packages.py
                found = any(
                    (det and det in name) or (choco_name and choco_name in name)
                    for name in sw_names
                )
                if not found:
                    still_missing.append(miss)
            removed = len(p["missing"]) - len(still_missing)
            if removed:
                p["missing"] = still_missing
                p["installed_count"] = p["total_agents"] - len(still_missing)

        # Summary neu berechnen
        all_agent_ids = {a["agent_id"] for a in all_agents}
        noncompliant_ids = set()
        for p in overview["required_packages"]:
            for m in p.get("missing", []):
                noncompliant_ids.add(m["agent_id"])
        overview["noncompliant_agents"] = len(noncompliant_ids)
        overview["fully_compliant_agents"] = len(all_agent_ids) - len(noncompliant_ids)

    return overview


@router.post("/admin/api/compliance/fix", dependencies=[Depends(_require_admin)])
async def fix_compliance(stage: str = "all"):
    """Auf allen nicht-compliant Agents die fehlenden required-Pakete nachinstallieren.
    Dispatched ueber shared install-pfad pro Agent+Paket.

    `stage` filtert Agents nach Ring. Staged-Pakete muessen explizit
    Ring haben — sonst wird das Paket uebersprungen und der Skip gemeldet."""
    from routes.install import dispatch_install_for_agent
    _check_stage(stage)
    allowed_agents = {a["agent_id"] for a in
                      await database.get_agents_by_ring(_stage_to_ring_filter(stage))}

    overview = await database.get_compliance_overview()
    dispatched = 0
    failed: list[str] = []
    skipped_staged: list[str] = []
    for p in overview["required_packages"]:
        pkg = await database.get_package(p["name"])
        if not pkg:
            continue
        if pkg.get("staged_rollout") and stage == "all":
            skipped_staged.append(p["name"])
            continue
        for miss in p["missing"]:
            if miss["agent_id"] not in allowed_agents:
                continue
            try:
                await dispatch_install_for_agent(
                    miss["agent_id"], miss.get("hostname") or "", pkg,
                    queue_if_offline=True,
                    triggered_by="compliance:fix",
                )
                dispatched += 1
            except Exception as e:
                failed.append(f"{miss.get('hostname')}/{p['name']}: {e}")
    return {
        "ok":             True,
        "dispatched":     dispatched,
        "failed":         failed,
        "skipped_staged": skipped_staged,
    }


@router.get("/admin/api/dashboard", dependencies=[Depends(_require_admin)])
async def get_dashboard():
    """Aggregierte Fleet-KPIs + neueste Events fuer die Home-Sicht.
    Eine Request um alles rendern zu koennen — kein N+1 im Frontend."""
    stats = await database.get_fleet_stats()
    errors = await database.get_fleet_errors(limit=10)
    recent_installs = await database.get_recent_installs(limit=15)
    top_outdated = await database.get_top_outdated_packages(limit=8)
    return {
        "stats":           stats,
        "errors":          errors,
        "recent_installs": recent_installs,
        "top_outdated":    top_outdated,
    }


@router.get("/admin/api/fleet-errors", dependencies=[Depends(_require_admin)])
async def get_fleet_errors_endpoint(limit: int = 200, include_acked: bool = False):
    """Liste ALLER aktiven Install-Fehler flottenweit. Fuer den Fehler-Tab.
    Default: nur un-acked. `include_acked=1` zeigt auch bestaetigte."""
    limit = max(1, min(limit, 1000))
    errors = await database.get_fleet_errors(limit=limit, include_acked=include_acked)
    return {"errors": errors, "total": len(errors)}


@router.post("/admin/api/agents/{agent_id}/ack-error",
             dependencies=[Depends(_require_admin)])
async def ack_agent_error_endpoint(agent_id: str):
    """Markiert den letzten Fehler eines Agents als bestaetigt.
    Fehlermeldung + voller Output bleiben zur Einsicht erhalten."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    await database.ack_agent_error(agent_id)
    return {"ok": True}


@router.post("/admin/api/fleet-errors/ack-all",
             dependencies=[Depends(_require_admin)])
async def ack_all_errors_endpoint():
    """Bulk-Ack aller offenen Fehler."""
    count = await database.ack_all_errors()
    return {"ok": True, "acked": count}


# ── Errors v2: action_log-basiertes Acknowledge / Delete ────────────────────


class _BulkErrorIdsBody(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=200)

    @field_validator("ids", mode="before")
    @classmethod
    def _coerce_ids(cls, v):
        if isinstance(v, list):
            out: list[int] = []
            for x in v:
                try:
                    out.append(int(x))
                except (TypeError, ValueError):
                    raise ValueError("ids muessen Integer sein")
            return out
        raise ValueError("ids muss eine Liste sein")


@router.get("/admin/api/errors", dependencies=[Depends(_require_admin)])
async def get_errors_v2(
    show: str = Query(default="open", pattern=r"^(open|acked|all)$"),
    limit: int = Query(default=500, ge=1, le=1000),
):
    """Listet action_log-Eintraege mit status='error'.
    show=open (default) | acked | all.
    Zusaetzlich: Counts (open/acked/total) fuer Header-Anzeige."""
    errors = await database.get_action_log_errors(show=show, limit=limit)
    counts = await database.get_action_log_error_counts()
    return {"errors": errors, "counts": counts, "show": show}


@router.post("/admin/api/errors/{log_id}/ack",
             dependencies=[Depends(_require_admin)])
async def ack_error_endpoint(log_id: int):
    """Markiert einen action_log-Fehler als bestaetigt (acked)."""
    if log_id < 1:
        raise HTTPException(status_code=400, detail="Ungueltige ID")
    ok = await database.ack_action_log_error(log_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Fehler-Eintrag nicht gefunden")
    return {"ok": True}


@router.delete("/admin/api/errors/{log_id}",
               dependencies=[Depends(_require_admin)])
async def delete_error_endpoint(log_id: int):
    """Loescht einen einzelnen action_log-Eintrag."""
    if log_id < 1:
        raise HTTPException(status_code=400, detail="Ungueltige ID")
    ok = await database.delete_action_log_row(log_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Eintrag nicht gefunden")
    return {"ok": True}


@router.post("/admin/api/errors/bulk-ack",
             dependencies=[Depends(_require_admin)])
async def bulk_ack_errors_endpoint(body: _BulkErrorIdsBody):
    """Mehrere Fehler in einem Rutsch bestaetigen (max 200)."""
    count = await database.bulk_ack_action_log(body.ids)
    return {"ok": True, "acked": count}


@router.post("/admin/api/errors/bulk-delete",
             dependencies=[Depends(_require_admin)])
async def bulk_delete_errors_endpoint(body: _BulkErrorIdsBody):
    """Mehrere Fehler in einem Rutsch loeschen (max 200)."""
    count = await database.bulk_delete_action_log(body.ids)
    return {"ok": True, "deleted": count}


class QueueCommandBody(BaseModel):
    agent_id: str
    package_name: str
    action: str = Field(pattern=r"^(install|uninstall)$")


@router.post("/admin/api/queue-command")
async def queue_command(body: QueueCommandBody, admin: dict = Depends(_require_admin)):
    """Legt einen Befehl als action_log mit status='queued' an. Der Queue-Tick
    dispatched, sobald der Agent ueber Tactical online ist."""
    if not _AGENT_ID_RE.fullmatch(body.agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    agent = await _resolve_agent(body.agent_id)
    pkg = await database.get_package(body.package_name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    action = body.action
    if action == "install":
        # Update eines installierten winget/choco-Pakets als upgrade vormerken
        from routes.install import intended_install_action
        action = await intended_install_action(body.agent_id, pkg)
    existing = await database.has_pending_action(
        body.agent_id, body.package_name, action=action,
    )
    if not existing and action == "upgrade":
        existing = await database.has_pending_action(
            body.agent_id, body.package_name, action="install",
        )
    if existing:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Bereits eine Aktion ({existing['status']}) fuer "
                f"{body.package_name!r} auf {agent['hostname']} (id={existing['id']})."
            ),
        )
    log_id = await database.create_queued_action_log(
        agent_id=body.agent_id,
        hostname=agent["hostname"],
        package_name=pkg["name"],
        display_name=pkg.get("display_name") or pkg["name"],
        pkg_type=pkg.get("type") or "custom",
        action=action,
        triggered_by=f"admin:{(admin or {}).get('username') or 'admin'}",
    )
    return {"ok": True, "log_id": log_id, "message": "Befehl vorgemerkt."}


@router.post("/admin/api/action-log/{log_id}/cancel-queued",
             dependencies=[Depends(_require_admin)])
async def cancel_queued_action_endpoint(log_id: int):
    """Bricht einen vorgemerkten (queued) Befehl ab. Nur fuer status=queued.
    Workflow-Steps nicht einzeln: der Run wartete sonst bis zum Timeout auf
    einen Callback, der nie kommt — dafuer den Workflow abbrechen."""
    async with database._db() as db:
        async with db.execute(
            "SELECT workflow_run_id FROM action_log WHERE id = ? AND status = 'queued'",
            (log_id,),
        ) as cur:
            row = await cur.fetchone()
    if row and row[0]:
        raise HTTPException(
            status_code=409,
            detail=f"Teil von Workflow-Run #{row[0]} — bitte den Workflow abbrechen.",
        )
    ok = await database.cancel_queued_action(log_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Kein vorgemerkter Eintrag mit dieser ID.")
    return {"ok": True}


@router.post("/admin/api/action-log/{log_id}/abort-running")
async def abort_running_action_endpoint(log_id: int, user: dict = Depends(_require_admin)):
    """Beendet einen laufenden Eintrag von Hand (status error) und gibt den
    Installer-Slot sofort frei — statt auf den Watchdog (action_running_timeout_min)
    zu warten. Gedacht fuer den Fall, dass sicher kein Callback mehr kommt, z.B.
    Rechner mitten in der Installation neu gestartet. Ein spaeter doch
    eintreffender Callback wird ignoriert (receive_callback nimmt nur
    pending/running an). Workflow-Steps nicht einzeln: dafuer den Workflow abbrechen."""
    entry = await database.get_action_log_detail(log_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Eintrag nicht gefunden")
    if entry.get("workflow_run_id"):
        raise HTTPException(
            status_code=409,
            detail=f"Teil von Workflow-Run #{entry['workflow_run_id']} — bitte den Workflow abbrechen.",
        )
    if entry.get("status") not in ("pending", "running") or entry.get("completed_at"):
        raise HTTPException(status_code=409, detail="Nur laufende Einträge können beendet werden.")
    who = (user or {}).get("username") or "admin"
    # Erst auf dem Rechner stoppen, dann den Slot freigeben — sonst startet der
    # naechste Wartende, waehrend der alte winget noch den Installations-Lock haelt.
    from routes.install import kill_job_on_agent
    killed, reachable = await kill_job_on_agent(
        entry.get("agent_id") or "", entry.get("hostname") or "", entry.get("job_id") or "",
        entry.get("pkg_type") or "", entry.get("package_name") or "")
    if killed:
        where = "Auf dem Rechner beendet: " + ", ".join(killed) + "."
    elif reachable:
        where = "Auf dem Rechner lief dazu nichts mehr."
    else:
        where = "Rechner nicht erreichbar, wird vor dem nächsten Auftrag dort beendet."
    ok = await database.abort_running_action(
        log_id, f"Von Hand beendet ({who}). {where}", kill_pending=not reachable)
    if not ok:
        # Waehrend des Stoppens (bis 60 s) regulaer fertig geworden
        now = await database.get_action_log_detail(log_id) or {}
        return {"ok": True, "already_done": True, "status": now.get("status"),
                "killed": killed, "reachable": reachable}
    logger.info("action-log %s von Hand beendet durch %s (%s)", log_id, who, where)
    import action_queue
    await action_queue.tick()
    return {"ok": True, "killed": killed, "reachable": reachable}



@router.delete("/admin/api/action-log/{log_id}", dependencies=[Depends(_require_admin)])
async def delete_action_log_entry(log_id: int):
    """Einzelnen Action-Log-Eintrag loeschen — nur abgeschlossene. Ein offener
    Eintrag haelt den Installer-Slot des Agents; ihn zu loeschen gaebe den
    Slot frei, waehrend die Installation weiterlaeuft, und der naechste
    Wartende startete parallel. Wartende erst abbrechen."""
    async with database._db() as db:
        res = await db.execute(
            "DELETE FROM action_log WHERE id = ? "
            "AND status NOT IN ('queued','pending','running')",
            (log_id,),
        )
        await db.commit()
        if res.rowcount == 0:
            async with db.execute("SELECT status FROM action_log WHERE id = ?", (log_id,)) as cur:
                row = await cur.fetchone()
            if row:
                raise HTTPException(
                    status_code=409,
                    detail="Offene Aktionen können nicht gelöscht werden. Wartende zuerst abbrechen.",
                )
            raise HTTPException(status_code=404, detail="Eintrag nicht gefunden")
    return {"ok": True}


@router.get("/admin/api/agents/{agent_id}/queue", dependencies=[Depends(_require_admin)])
async def get_agent_queue(agent_id: str):
    """Warteschlange eines Agents: was laeuft, was wartet in welcher Reihenfolge."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    return {"items": await database.list_agent_queue(agent_id)}


@router.post("/admin/api/action-log/{log_id}/prioritize", dependencies=[Depends(_require_admin)])
async def prioritize_action_endpoint(log_id: int):
    """Wartenden Eintrag an die Spitze seiner Lane ziehen."""
    if not await database.prioritize_action(log_id):
        raise HTTPException(status_code=409, detail="Nur wartende Einträge können vorgezogen werden.")
    entry = await database.get_action_log_detail(log_id)
    if entry:
        import action_queue
        action_queue.kick_soon(entry["agent_id"])
    return {"ok": True}


@router.delete("/admin/api/action-log", dependencies=[Depends(_require_admin)])
async def delete_action_log_bulk(status: str = Query(default="error")):
    """Bulk-Loesch: alle Eintraege mit gegebenem Status."""
    if status not in ("error", "skipped", "success", "retried"):
        raise HTTPException(status_code=400, detail="Nur error/skipped/success/retried loeschbar")
    async with database._db() as db:
        res = await db.execute("DELETE FROM action_log WHERE status = ?", (status,))
        await db.commit()
    return {"ok": True, "deleted": res.rowcount}


class BulkWingetImportBody(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=500)
    category: str = Field(default="Allgemein", min_length=1, max_length=40)

    @field_validator("ids", mode="before")
    @classmethod
    def _normalize_ids(cls, v):
        if isinstance(v, str):
            # Textarea: whitespace- oder komma-getrennt
            parts = [line.strip() for line in v.replace(",", "\n").split("\n")]
            return [p for p in parts if p]
        return v

    @field_validator("category")
    @classmethod
    def _check_cat(cls, v: str) -> str:
        if not _TEXT_RE.fullmatch(v):
            raise ValueError("Kategorie enthaelt ungueltige Zeichen")
        return v


@router.post("/admin/api/winget/bulk-activate", dependencies=[Depends(_require_admin)])
async def bulk_activate_winget(body: BulkWingetImportBody):
    """Mehrere winget-IDs in einem Rutsch zur Whitelist. Metadaten werden
    pro ID aus dem lokalen Catalog geholt (display_name, publisher, version).

    Skip-Logik: IDs die schon in der Whitelist sind werden uebersprungen,
    ungueltig formatierte IDs landen in `errors`. Gibt alle drei Listen
    zurueck damit das UI sagen kann „30 hinzugefuegt, 5 skipped, 2 ungueltig".
    """
    added: list[str] = []
    skipped: list[str] = []
    errors: list[dict] = []

    existing = {p["name"] for p in await database.get_packages()}
    default_staged = (
        (await runtime_value("rollout_default_staged")) or "false"
    ).lower() in ("true", "1", "yes", "on")

    for raw in body.ids:
        wid = raw.strip()
        if not _WINGET_ID_RE.fullmatch(wid):
            errors.append({"id": raw, "error": "Ungueltige winget-ID"})
            continue
        if wid in existing:
            skipped.append(wid)
            continue
        try:
            details = await winget_catalog.get_details(wid)
        except Exception:
            details = None
        display_name = (details or {}).get("name") or wid
        publisher    = (details or {}).get("publisher")
        try:
            await database.upsert_winget_package(
                name=wid,
                display_name=display_name,
                category=body.category,
                publisher=publisher,
                version_pin=None,
                winget_scope="auto",
            )
            if default_staged:
                await database.update_package_staged(wid, True)
            added.append(wid)
            existing.add(wid)
        except Exception as e:
            errors.append({"id": wid, "error": str(e)[:200]})

    return {
        "ok":      True,
        "added":   added,
        "skipped": skipped,
        "errors":  errors,
        "totals":  {"added": len(added), "skipped": len(skipped), "errors": len(errors)},
    }


# ── Action Log ─────────────────────────────────────────────────────────────────

@router.get("/admin/api/action-log", dependencies=[Depends(_require_admin)])
async def get_action_log_list(
    agent_id: str | None = Query(default=None),
    package_name: str | None = Query(default=None),
    status: str | None = Query(default=None),
    pkg_type: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    sort: str = Query(default="created", pattern="^(created|activity)$"),
):
    return await database.get_action_log(
        agent_id=agent_id, package_name=package_name,
        status=status, pkg_type=pkg_type, q=q,
        limit=limit, offset=offset, sort=sort,
    )


@router.get("/admin/api/action-log/{log_id}", dependencies=[Depends(_require_admin)])
async def get_action_log_entry(log_id: int):
    entry = await database.get_action_log_detail(log_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Eintrag nicht gefunden")
    # job_id ist das Geheimnis fuer Skript-Abruf und Callback des Agents —
    # gehoert nicht in die Admin-Oberflaeche (auch Betrachter sehen das Log).
    entry.pop("job_id", None)
    return entry


@router.post("/admin/api/action-log/{log_id}/retry", dependencies=[Depends(_require_admin)])
async def retry_action(log_id: int):
    original = await database.get_action_log_detail(log_id)
    if not original:
        raise HTTPException(status_code=404, detail="Eintrag nicht gefunden")
    if original["status"] != "error":
        raise HTTPException(status_code=400, detail="Nur fehlgeschlagene Aktionen wiederholbar")

    from routes.install import dispatch_install_for_agent, dispatch_uninstall_for_agent

    pkg = await database.get_package(original["package_name"])
    if not pkg and original["pkg_type"] != "winget":
        raise HTTPException(status_code=404, detail="Paket nicht mehr vorhanden")

    # Dummy-pkg fuer winget ad-hoc wenn Paket geloescht wurde
    if not pkg:
        pkg = {
            "name": original["package_name"],
            "display_name": original["display_name"],
            "type": original["pkg_type"],
        }

    if original["action"] == "uninstall":
        result = await dispatch_uninstall_for_agent(
            original["agent_id"], original["hostname"], pkg,
            triggered_by="admin:retry",
        )
    else:
        result = await dispatch_install_for_agent(
            original["agent_id"], original["hostname"], pkg,
            triggered_by="admin:retry",
        )
    return {"ok": True, **result}


@router.get("/admin/api/agents/{agent_id}/action-summary",
            dependencies=[Depends(_require_admin)])
async def get_agent_action_summary(agent_id: str):
    errors = await database.get_action_log(agent_id=agent_id, status="error", limit=1)
    pending = await database.get_action_log(agent_id=agent_id, status="pending", limit=100)
    running = await database.get_action_log(agent_id=agent_id, status="running", limit=100)
    error_counts = await database.get_agent_error_counts()
    return {
        "error_count": error_counts.get(agent_id, 0),
        "pending_count": len(pending),
        "running_count": len(running),
        "last_error_at": errors[0]["created_at"] if errors else None,
    }


@router.get("/admin/api/agents", dependencies=[Depends(_require_admin)])
async def get_agents():
    agents = await database.get_agents()
    error_counts = await database.get_agent_error_counts()
    # Tactical-RMM last_seen mit-enrichen (gecachet 60s in tactical_client).
    # Bei API-Fehler bleibt rmm_last_seen einfach None.
    rmm_map: dict[str, str] = {}
    try:
        tc = get_rmm_client()
        rmm_agents = await tc._list_agents_cached()
        if rmm_agents:
            for ra in rmm_agents:
                aid = ra.get("agent_id")
                if aid:
                    rmm_map[aid] = ra.get("last_seen") or ""
    except Exception:
        pass
    for a in agents:
        a["error_count"] = error_counts.get(a["agent_id"], 0)
        a["rmm_last_seen"] = rmm_map.get(a["agent_id"]) or None
    return agents


@router.get("/admin/api/agents/{agent_id}/last-action-output",
            dependencies=[Depends(_require_admin)])
async def get_agent_last_action_output(agent_id: str):
    """Voller stdout-Tail der letzten Aktion auf einem Agent — fuer das
    Fehler-Detail-Modal im Admin-UI."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    data = await database.get_last_action_output(agent_id)
    if not data:
        raise HTTPException(status_code=404, detail="Keine Aktions-Daten")
    return data


@router.get("/admin/api/agents/{agent_id}/installs", dependencies=[Depends(_require_admin)])
async def get_agent_installs(agent_id: str, limit: int = Query(default=200, ge=1, le=1000)):
    # Primaer aus action_log, Fallback auf install_log fuer alte Eintraege
    entries = await database.get_action_log(agent_id=agent_id, limit=limit)
    if entries:
        return entries
    return await database.get_install_log(agent_id=agent_id, limit=limit)


@router.get("/admin/api/agents/{agent_id}/managed", dependencies=[Depends(_require_admin)])
async def get_agent_managed_packages(agent_id: str):
    """Pakete die dieser Agent über das Self-Service-Center installiert hat,
    inkl. installierter Version und Outdated-Flag."""
    return await database.get_agent_installations(agent_id)


# ── Agent Lifecycle: Revoke / Delete / Ban / Unban ────────────────────────────

_AGENT_ID_RE = re.compile(r"^[a-zA-Z0-9\-]{8,64}$")


class BanRequest(BaseModel):
    reason: str = Field(default="", max_length=500)

    @field_validator("reason")
    @classmethod
    def _check_reason(cls, v: str) -> str:
        if v and not _NO_CTRL_RE.fullmatch(v):
            raise ValueError("Reason enthält Steuerzeichen")
        return v


@router.post(
    "/admin/api/agents/{agent_id}/revoke",
    dependencies=[Depends(_require_admin)],
)
async def revoke_agent_token(agent_id: str):
    """Bumpt token_version → alle existierenden Tokens für diesen Agent werden
    sofort ungültig. Der Client kriegt beim nächsten Request 401 'Token wurde
    widerrufen' und muss neu registriert werden."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    agent = await database.get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent nicht gefunden")
    await database.bump_token_version(agent_id)
    new_tv = await database.get_token_version(agent_id)
    return {"ok": True, "agent_id": agent_id, "new_token_version": new_tv}


@router.delete(
    "/admin/api/agents/{agent_id}",
    dependencies=[Depends(_require_admin)],
)
async def delete_agent_endpoint(agent_id: str):
    """Löscht einen Agent komplett: agent_installations + install_log + agents.
    Tokens werden dadurch automatisch ungültig (default-token_version=1).
    Der Eintrag im agent_blocklist (falls vorhanden) bleibt unangetastet, damit
    ein bewusst gebannter Client nach Re-Register nicht wieder durchkommt."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    agent = await database.get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent nicht gefunden")
    await database.delete_agent(agent_id)
    return {"ok": True}


@router.post(
    "/admin/api/agents/{agent_id}/ban",
    dependencies=[Depends(_require_admin)],
)
async def ban_agent_endpoint(
    agent_id: str,
    body: BanRequest,
    user: dict = Depends(_require_admin),
):
    """Setzt einen Agent auf die Blocklist. Bumpt zusätzlich token_version,
    damit auch der laufende Token sofort tot ist."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    agent = await database.get_agent(agent_id)
    hostname = agent["hostname"] if agent else None
    await database.ban_agent(
        agent_id=agent_id,
        hostname=hostname,
        banned_by=user.get("username") or "unknown",
        reason=(body.reason.strip() or None),
    )
    if agent:
        await database.bump_token_version(agent_id)
    return {"ok": True, "agent_id": agent_id, "banned_by": user.get("username")}


@router.post(
    "/admin/api/agents/{agent_id}/unban",
    dependencies=[Depends(_require_admin)],
)
async def unban_agent_endpoint(agent_id: str):
    """Entfernt einen Agent von der Blocklist. Erlaubt erneutes Re-Register."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    removed = await database.unban_agent(agent_id)
    if not removed:
        raise HTTPException(status_code=404, detail="Agent war nicht gebannt")
    return {"ok": True, "agent_id": agent_id}


@router.get("/admin/api/blocklist", dependencies=[Depends(_require_admin)])
async def list_blocklist():
    """Liste aller gebannten Agents (auch der gelöschten)."""
    return await database.get_blocklist()


# ── Distribution Overview + Admin-Triggered Install/Uninstall ─────────────────

@router.get("/admin/api/distributions", dependencies=[Depends(_require_admin)])
async def get_distributions(
    q: str = "",
    type: str = "all",
    outdated_only: bool = False,
    sort: str = "outdated_desc",
    offset: int = 0,
    limit: int = 100,
):
    """
    Paginierte Paket-Uebersicht ueber alle drei Typen (winget/choco/custom).

    Scale-Design: bei 2000+ Paketen wird NICHT mehr alles client-side
    geladen. Das Frontend schickt Filter/Sort/Pagination als Query-Params
    und bekommt summary-only Zeilen zurueck. Agent-Details fuer ein
    einzelnes Paket werden separat via `/admin/api/packages/{name}/agents`
    lazy-geladen wenn der Admin auf eine Zeile klickt.

    Query-Params:
      q             - Substring-Filter auf name + display_name
      type          - 'all' | 'winget' | 'choco' | 'custom'
      outdated_only - True → nur Pakete mit outdated > 0
      sort          - 'outdated_desc' (default) | 'name_asc' | 'devices_desc'
      offset/limit  - Pagination (limit max 500 — clamp)

    Response: {items: [...], total: N, offset, limit} — total ist die
    Gesamtzahl nach Filter (ohne Pagination), das Frontend braucht's fuer
    Infinite-Scroll / „X von Y Pakete".
    """
    if type not in ("all", "winget", "choco", "custom", "plugin", "extension"):
        raise HTTPException(status_code=400, detail="Ungueltiger type-Filter")
    if sort not in ("outdated_desc", "name_asc", "devices_desc"):
        raise HTTPException(status_code=400, detail="Ungueltiger sort-Parameter")
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    needle = (q or "").strip().lower()

    packages = await database.get_packages()

    # Vorfilter by type + query
    if type != "all":
        packages = [p for p in packages if (p.get("type") or "choco") == type]
    if needle:
        packages = [
            p for p in packages
            if needle in (p.get("name") or "").lower()
            or needle in (p.get("display_name") or "").lower()
        ]

    # Summary-Zaehler: BULK statt N+1. Vorher pro Paket 1-2 DB-Calls
    # (jede _db()-Connection = eigener Thread + PRAGMA-Roundtrips) — bei
    # vielen Paketen hunderte Connection-Spawns pro Request, Pagination
    # griff erst nach Vollberechnung. Jetzt: 4 Queries fuer alles.
    failed_counts = await database.get_package_failed_counts()
    custom_summaries = await database.get_agent_installation_summaries()
    winget_states = await database.get_all_winget_state_versions()
    choco_states = await database.get_all_choco_state_versions()
    version_labels = await database.get_version_labels(
        [p.get("current_version_id") for p in packages
         if (p.get("type") or "choco") in ("custom", "plugin")]
    )
    items = []
    for pkg in packages:
        ptype = pkg.get("type") or "choco"
        total = current = outdated = unknown = 0
        current_label = None

        if ptype in ("custom", "extension", "plugin"):
            summary = custom_summaries.get(pkg["name"], {})
            total    = summary.get("total", 0)
            current  = summary.get("current", 0)
            outdated = summary.get("outdated", 0)
            unknown  = summary.get("unknown", 0)
            if ptype == "extension":
                current_label = pkg.get("ext_version")
            elif pkg.get("current_version_id"):
                current_label = version_labels.get(pkg["current_version_id"])
        elif ptype in ("winget", "choco"):
            # Outdated-Zaehlung muss die gleiche Heuristik nutzen wie die
            # Detail-Sicht (list_package_agents): Scanner-available_version
            # ODER installed_version semver-kleiner als target_version. Nur
            # auf Scanner zu vertrauen verfehlt Agents deren Scan-Cache
            # keinen av-Hint hat — dominanter Fall bei choco, weil
            # `choco outdated` nur das Repo befragt, nicht die admin-gesetzte
            # version_pin.
            #
            # Performance: bewusst NICHT resolve_target_version() rufen — das
            # macht pro Paket einen extra DB-Hit (winget: catalog-detail-query)
            # und in der Distributions-Liste laufen wir ueber viele Pakete
            # seriell. Stattdessen target_version aus den Daten ableiten die
            # wir ohnehin schon laden: version_pin > latest(available_version
            # im Fleet). Das deckt 100% der choco-Faelle ab (kein lokaler
            # Catalog) und 99% der winget-Faelle (Fleet sieht den av zuerst).
            # Pakete ohne Pin UND ohne av im Fleet bleiben am Scanner-Signal
            # haengen — das war das Vor-Fix-Verhalten und ist hier akzeptabel,
            # weil ohne Ziel auch kein „outdated"-Vergleich moeglich ist.
            if ptype == "winget":
                raw = winget_states.get(pkg["name"].lower(), [])
            else:
                raw = choco_states.get(pkg["name"].lower(), [])
            total = len(raw)
            _all_v = set()
            _avs = []
            for r in raw:
                iv = r.get("installed_version"); av = r.get("available_version")
                if iv: _all_v.add(iv)
                if av:
                    _all_v.add(av)
                    _avs.append(av)
            target_version = pkg.get("version_pin")
            if not target_version and _avs:
                target_version = winget_catalog.latest_version(_avs)
            for r in raw:
                iv = r.get("installed_version"); av = r.get("available_version")
                if not iv:
                    unknown += 1
                elif av or winget_catalog.is_outdated(iv, target_version):
                    outdated += 1
                else:
                    current += 1
            if pkg.get("version_pin"):
                current_label = pkg["version_pin"]
            elif _all_v:
                current_label = max(_all_v)
            else:
                current_label = "kein Pin"

        if outdated_only and outdated == 0:
            continue

        items.append({
            "name":                  pkg["name"],
            "display_name":          pkg["display_name"],
            "category":              pkg.get("category"),
            "type":                  ptype,
            "current_version_label": current_label,
            "filename":              pkg.get("filename"),
            "size_bytes":            pkg.get("size_bytes"),
            "winget_publisher":      pkg.get("winget_publisher"),
            "winget_scope":          pkg.get("winget_scope") or "auto" if ptype == "winget" else None,
            "has_uninstall":         bool(pkg.get("uninstall_cmd")) if ptype == "custom" else True,
            "summary": {
                "total":    total,
                "current":  current,
                "outdated": outdated,
                "unknown":  unknown,
                "failed":   failed_counts.get(pkg["name"], 0),
            },
        })

    # Sort
    if sort == "outdated_desc":
        items.sort(key=lambda x: (
            -(x["summary"]["outdated"]),
            -(x["summary"]["total"]),
            (x.get("display_name") or "").lower(),
        ))
    elif sort == "devices_desc":
        items.sort(key=lambda x: (
            -(x["summary"]["total"]),
            (x.get("display_name") or "").lower(),
        ))
    else:  # name_asc
        items.sort(key=lambda x: (x.get("display_name") or "").lower())

    total_matching = len(items)
    page = items[offset:offset + limit]

    return {
        "items":  page,
        "total":  total_matching,
        "offset": offset,
        "limit":  limit,
    }


async def _resolve_agent(agent_id: str) -> dict:
    """Findet Agent-Hostname oder wirft 404."""
    for a in await database.get_agents():
        if a["agent_id"] == agent_id:
            return a
    raise HTTPException(status_code=404, detail="Agent nicht gefunden")


async def _agent_online_check(agent_id: str) -> tuple[bool, str]:
    """Pre-Flight: ist der Agent ueber Tactical erreichbar?
    Returns (online, reason). Bei API-Fehler -> (False, 'check_failed')."""
    try:
        info = await get_rmm_client().check_agent_status(agent_id)
    except Exception as e:
        logger.warning("agent_online_check %s: %s", agent_id[:12], e)
        return (False, "check_failed")
    status = (info or {}).get("status") or "unknown"
    if status == "online":
        return (True, "online")
    return (False, status)


def _queueable_payload(
    agent_id: str, hostname: str, pkg: dict, action: str, reason: str
) -> dict:
    """Antwort-Body wenn ein Befehl wegen Offline-Agent nicht abgesetzt
    wurde. Frontend erkennt `queueable=True` und bietet 'Vormerken' an."""
    return {
        "ok": False,
        "queueable": True,
        "agent_id": agent_id,
        "hostname": hostname,
        "package_name": pkg["name"],
        "display_name": pkg.get("display_name") or pkg["name"],
        "pkg_type": pkg.get("type") or "custom",
        "action": action,
        "reason": reason,
        "message": f"Agent {hostname!r} nicht erreichbar (Status: {reason}). Befehl kann vorgemerkt werden.",
    }


@router.post("/admin/api/agents/{agent_id}/install/{package_name}")
async def admin_install_on_agent(
    agent_id: str, package_name: str,
    force: int = 0,
    admin: dict = Depends(_require_admin),
):
    """Admin-getriggerter Install (oder Upgrade bei winget) eines whitelisted
    Pakets auf einem einzelnen Agent. Dispatch nach packages.type — die ganze
    Logik sitzt im shared `dispatch_install_for_agent` Helper damit Profile-
    Apply und Bulk-Install denselben Pfad benutzen koennen.

    Query: `?force=1` triggert einen Reinstall (winget/choco --force, fuer
    custom MSI ist die Install-Aktion ohnehin als Repair idempotent).
    """
    from routes.install import dispatch_install_for_agent

    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    pkg = await database.get_package(package_name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")

    agent = await _resolve_agent(agent_id)
    trig = f"admin:{(admin or {}).get('username') or 'admin'}"
    online, reason = await _agent_online_check(agent_id)
    if not online:
        return _queueable_payload(agent_id, agent["hostname"], pkg, "install", reason)
    result = await dispatch_install_for_agent(
        agent_id, agent["hostname"], pkg, triggered_by=trig, force=bool(force),
    )
    return {"ok": True, "agent": agent["hostname"], **result}


@router.post("/admin/api/agents/{agent_id}/uninstall/{package_name}")
async def admin_uninstall_on_agent(
    agent_id: str, package_name: str, admin: dict = Depends(_require_admin),
):
    """Admin-getriggerter Uninstall eines whitelisted Pakets auf einem
    einzelnen Agent. Dispatch nach packages.type — nutzt den shared
    dispatch_uninstall_for_agent Helper (inkl. action_log Tracking)."""
    from routes.install import dispatch_uninstall_for_agent

    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    pkg = await database.get_package(package_name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")

    agent = await _resolve_agent(agent_id)
    trig = f"admin:{(admin or {}).get('username') or 'admin'}"
    online, reason = await _agent_online_check(agent_id)
    if not online:
        return _queueable_payload(agent_id, agent["hostname"], pkg, "uninstall", reason)
    result = await dispatch_uninstall_for_agent(
        agent_id, agent["hostname"], pkg, triggered_by=trig,
    )
    return {"ok": True, "agent": agent["hostname"], **result}


@router.post("/admin/api/agents/{agent_id}/downgrade/{package_name}")
async def admin_downgrade_on_agent(
    agent_id: str, package_name: str, admin: dict = Depends(_require_admin),
):
    """Admin-getriggertes Downgrade eines gepinnten winget/choco-Pakets auf
    die version_pin — nur wenn installiert > pin. winget = uninstall+install@pin,
    choco = --allow-downgrade. Shared `dispatch_downgrade_for_agent`.

    v1: Agent muss online sein (Downgrade wird nicht gequeued — der Queue-Tick
    kennt die downgrade-Action nicht)."""
    from routes.install import dispatch_downgrade_for_agent
    import winget_catalog as _wc

    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    pkg = await database.get_package(package_name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    ptype = pkg.get("type") or "choco"
    if ptype not in ("winget", "choco"):
        raise HTTPException(status_code=400, detail="Downgrade nur fuer winget/choco moeglich")
    pin = (pkg.get("version_pin") or "").strip()
    if not pin:
        raise HTTPException(status_code=400, detail="Paket ist nicht gepinnt (kein version_pin)")

    agent = await _resolve_agent(agent_id)
    if ptype == "winget":
        st = (await database.get_agent_winget_state(agent_id)).get(package_name)
    else:
        st = (await database.get_agent_choco_state(agent_id)).get(package_name.lower())
    installed = (st or {}).get("installed_version")
    if not installed or not _wc.is_outdated(pin, installed):
        raise HTTPException(
            status_code=400,
            detail=f"Kein Downgrade noetig (installiert={installed}, pin={pin})",
        )

    online, reason = await _agent_online_check(agent_id)
    if not online:
        raise HTTPException(status_code=409, detail=f"Agent offline — Downgrade nicht moeglich ({reason})")
    trig = f"admin:{(admin or {}).get('username') or 'admin'}"
    result = await dispatch_downgrade_for_agent(
        agent_id, agent["hostname"], pkg, triggered_by=trig,
    )
    return {"ok": True, "agent": agent["hostname"], **result}


_SOFTWARE_PARENS_RE = re.compile(r"\s*[\(\[].*?[\)\]]\s*")
_SOFTWARE_WS_RE = re.compile(r"\s+")
_SOFTWARE_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")


def _normalize_software_name(name: str) -> str:
    if not name:
        return ""
    s = _SOFTWARE_PARENS_RE.sub(" ", name)
    return _SOFTWARE_WS_RE.sub(" ", s).strip().lower()


def _alnum_haystack(name: str) -> str:
    return _SOFTWARE_NON_ALNUM_RE.sub("", _normalize_software_name(name))


# MSI ProductCode (GUID in geschweiften Klammern). Tactical's software-Endpoint
# liefert die UninstallString — bei MSI typischerweise „MsiExec.exe /X{GUID}".
# Unser packages.uninstall_cmd folgt dem gleichen Schema. Match beide gegen-
# einander = deterministische Paket-Identifikation, robuster als Display-Name-
# Heuristik bei Mehrfach-MSIs mit gleichem Namen.
_PRODUCT_CODE_RE = re.compile(
    r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}"
)


def _extract_product_code(s: str | None) -> str | None:
    if not s:
        return None
    m = _PRODUCT_CODE_RE.search(s)
    return m.group(0).upper() if m else None


# Generische Architektur-/Edition-Tokens die KEIN sinnvoller Match-Anker sind.
# Wenn z. B. das letzte Segment einer winget-ID '64-bit' ist, würde
# 'Adobe.Acrobat.Reader.64-bit' sonst gegen 'Contoso Client 64bit' matchen — totaler
# Quatsch. Diese Tokens werden ignoriert.
_GENERIC_WINGET_TOKENS = frozenset({
    "64bit", "32bit", "x64", "x86", "amd64", "arm64", "arm",
    "win32", "win64", "msix", "msi", "exe", "appx",
    "pro", "home", "enterprise", "std", "standard", "ultimate",
    "free", "preview", "beta", "nightly",
    "en", "de", "english", "german", "deutsch",
})


def _winget_id_tokens(winget_id: str) -> tuple[list[str], str]:
    """Extracts comparable tokens from a winget PackageIdentifier.

    Each dot-separated segment is stripped of punctuation, lowercased, and
    kept if it is at least 3 alphanum chars, not purely numeric, and not in
    `_GENERIC_WINGET_TOKENS`. Returns (tokens, last_meaningful_segment).
    The last_meaningful_segment is the LAST kept token (skipping single-digit
    or generic trailing segments wie '7' bei RoyalApps.RoyalTS.7).
    """
    tokens: list[str] = []
    segs = (winget_id or "").lower().split(".")
    for seg in segs:
        seg_clean = _SOFTWARE_NON_ALNUM_RE.sub("", seg)
        if len(seg_clean) < 3:
            continue
        if seg_clean.isdigit():
            continue
        if seg_clean in _GENERIC_WINGET_TOKENS:
            continue
        tokens.append(seg_clean)
    last_clean = tokens[-1] if tokens else ""
    return tokens, last_clean


def _winget_match_strength(tactical_name: str, winget_id: str) -> int:
    """
    Score-basiertes Matching zwischen einem Tactical-Software-Scan Display-Namen
    und einer winget PackageIdentifier. Höhere Scores = stärkere Matches.

    Regeln:
      - Tokens werden gegen den alphanumerisch-normalisierten Display-Namen
        substring-gematcht.
      - Stark: mehrere Tokens matchen (Score = Summe der Längen).
      - Schwach (aber gültig): genau ein Token matcht UND es ist das letzte
        Segment der winget-ID. So matcht z. B. 'Bitwarden' gegen
        Bitwarden.Bitwarden, aber 'Microsoft Office' matcht NICHT
        Microsoft.Edge, weil 'microsoft' nicht das letzte Segment ist.
    """
    haystack = _alnum_haystack(tactical_name)
    if not haystack:
        return 0
    tokens, last_clean = _winget_id_tokens(winget_id)
    if not tokens:
        return 0
    matched = [t for t in tokens if t in haystack]
    if not matched:
        return 0
    if len(matched) >= 2:
        return sum(len(t) for t in matched)
    if len(matched) == 1 and last_clean and matched[0] == last_clean:
        return len(matched[0])
    return 0


@router.get(
    "/admin/api/agents/{agent_id}/software",
    dependencies=[Depends(_require_admin)],
)
async def get_agent_software(agent_id: str):
    """
    Liefert ALLE installierte Software auf einem Agent + Management-Status.

    Zwei Quellen werden gemerged:
      - agent_winget_state (per Tactical run_command winget export gescraped)
      - Tactical software-scan API (ARP-basiert)

    Pro Eintrag:
      managed     = True wenn das Paket in der Softshelf-Whitelist ist
      managed_type = winget | choco | custom | None
      package_name = der packages.name falls managed
      can_activate = True wenn ein winget-id existiert und das Paket noch
                     nicht whitelisted ist (One-Click-Aktivieren möglich)
    """
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    agent = await _resolve_agent(agent_id)

    # Quelle 1: Tactical software-scan
    tactical_error: str | None = None
    try:
        tactical_items = await get_rmm_client().get_installed_software(agent_id)
    except httpx.HTTPStatusError as e:
        logger.warning("software-scan HTTP %s for %s", e.response.status_code, agent_id)
        tactical_items = []
        tactical_error = (
            f"Tactical RMM nicht erreichbar (HTTP {e.response.status_code}). "
            "Liste zeigt nur von Softshelf verwaltete Pakete."
        )
    except (httpx.ConnectError, httpx.ReadTimeout, httpx.ConnectTimeout) as e:
        logger.warning("software-scan network error for %s: %s", agent_id, e)
        tactical_items = []
        tactical_error = (
            "Tactical RMM nicht erreichbar (Netzwerkfehler). "
            "Liste zeigt nur von Softshelf verwaltete Pakete."
        )
    except Exception as e:
        logger.warning("software-scan failed for %s: %s", agent_id, e)
        tactical_items = []
        tactical_error = f"Tactical-Scan fehlgeschlagen: {str(e)[:180]}"

    # Quelle 2: per-Agent winget state aus dem nightly Scan
    winget_state = await database.get_agent_winget_state(agent_id)

    # Quelle 2b: per-Agent choco state — wird vom choco_scanner befüllt
    # (nightly + nach jeder choco-Aktion). Liefert installed_version und
    # available_version pro choco-Paket, deterministisch.
    choco_state = await database.get_agent_choco_state(agent_id)

    # Whitelist nach Typ aufteilen + ProductCode-Index für deterministischen Match
    pkg_rows = await database.get_packages()
    winget_whitelist: dict[str, dict] = {}
    other_whitelist: list[dict] = []
    pkg_by_product_code: dict[str, dict] = {}
    for pkg in pkg_rows:
        ptype = pkg.get("type") or "choco"
        if ptype == "winget":
            winget_whitelist[pkg["name"]] = pkg
        else:
            other_whitelist.append(pkg)
            pc = _extract_product_code(pkg.get("uninstall_cmd"))
            if pc:
                pkg_by_product_code[pc] = pkg

    # Canonical Softshelf-Tracker fuer custom/plugin Installs. Wir holen den
    # hier vorne damit Pass 1 ihn zur Match-Plausibilisierung nutzen kann
    # (verhindert falsche Managed-Markierung wenn der Tactical-Software-Cache
    # nach einem Uninstall noch nicht refreshed ist, oder wenn zwei Pakete
    # in der Whitelist den gleichen Display-Name haben).
    tracked = await database.get_agent_installations(agent_id)
    tracked_pkg_names = {t["package_name"] for t in tracked}
    # Eigene Pakete mit aelterer Version — auch wenn die Row in Pass 1 ueber
    # den Tactical-Scan kommt, gleiche Zaehlung wie database.get_pending_updates.
    tracked_outdated_custom = {
        t["package_name"] for t in tracked
        if t.get("outdated") and t.get("type") == "custom"
    }

    def _find_other_match(
        display_name: str, tactical_uninstall: str | None,
    ) -> dict | None:
        # Strategie 1: ProductCode-Match. MSI ProductCodes sind weltweit
        # eindeutig — wenn beide bekannt + identisch ist die Zuordnung
        # deterministisch. Loest Mehrfach-MSI-Verwechslungen wie
        # ContosoStudio vs ContosoStudio-2.
        tactical_pc = _extract_product_code(tactical_uninstall)
        if tactical_pc and tactical_pc in pkg_by_product_code:
            return pkg_by_product_code[tactical_pc]

        # Strategie 2: Alphanum-Substring-Heuristik (Fallback fuer Nicht-MSI
        # bzw. Pakete ohne hinterlegten uninstall_cmd-PC).
        #   'FabrikamUCC' (whitelist) ↔ 'FABRIKAM UCC Client v4.5.6' (tactical)
        #   beide → 'fabrikamucc...' → fabrikamucc Substring-Match findet
        #   sich im längeren String.
        nl_alnum = _alnum_haystack(display_name)
        if not nl_alnum:
            return None
        for pkg in other_whitelist:
            for needle in (
                pkg.get("detection_name"),
                pkg.get("display_name"),
                pkg["name"],
            ):
                if not needle:
                    continue
                ln_alnum = _alnum_haystack(needle)
                if not ln_alnum or len(ln_alnum) < 3:
                    continue
                if ln_alnum in nl_alnum or nl_alnum in ln_alnum:
                    # Heuristik-Match fuer custom/plugin: nur akzeptieren wenn
                    # canonical Softshelf-Tracker das Paket auch kennt.
                    # Damit verschwinden (a) stale Tactical-Cache-Hits nach
                    # Uninstall, und (b) Verwechslungen wenn mehrere Pakete
                    # den gleichen Display-Name in ARP haben.
                    ptype = pkg.get("type") or "choco"
                    if ptype in ("custom", "plugin"):
                        if pkg["name"] not in tracked_pkg_names:
                            continue
                    return pkg
        return None

    items: list[dict] = []
    matched_winget_ids: set[str] = set()

    # Pass 1: Tactical-Items, mit Best-Score-Matching gegen winget_state
    for item in tactical_items:
        name = (item.get("name") or "").strip()
        if not name:
            continue
        version = (item.get("version") or "").strip() or None
        publisher = (item.get("publisher") or "").strip() or None

        # Bestes winget-Match finden (token-score-basiert)
        best_score = 0
        best_wid: str | None = None
        for wid in winget_state.keys():
            if wid in matched_winget_ids:
                continue
            score = _winget_match_strength(name, wid)
            if score > best_score:
                best_score = score
                best_wid = wid

        if best_wid:
            matched_winget_ids.add(best_wid)
            wstate = winget_state[best_wid]
            wpkg = winget_whitelist.get(best_wid)
            os_managed = is_os_managed(best_wid)
            avail = wstate.get("available_version")
            # OS-managed Pakete (Edge, Office, Teams, …) lassen sich NICHT
            # via winget upgraden — wir maskieren das Update-Flag und
            # markieren die Row als os_managed damit das UI einen klaren
            # Hinweis statt eines toten Update-Buttons rendern kann.
            effective_avail = None if os_managed else avail
            items.append({
                "name":              wpkg["display_name"] if wpkg else name,
                "winget_id":         best_wid,
                "installed_version": wstate.get("installed_version") or version,
                "available_version": effective_avail,
                "publisher":         (wpkg.get("winget_publisher") if wpkg else None) or publisher,
                "source":            "winget",
                "managed":           bool(wpkg),
                "managed_type":      "winget" if wpkg else None,
                "package_name":      best_wid if wpkg else None,
                "can_activate":      not wpkg and not os_managed,
                "update_available":  bool(effective_avail),
                "os_managed":        os_managed,
            })
            continue

        # Tactical-only: gegen choco/custom whitelist matchen.
        # Wir uebergeben die Tactical-UninstallString damit ein MSI
        # ProductCode-Match (eindeutig) der Display-Name-Heuristik
        # vorgezogen wird.
        wpkg = _find_other_match(name, item.get("uninstall"))
        items.append({
            "name":              name,
            "winget_id":         None,
            "installed_version": version,
            "available_version": None,
            "publisher":         publisher,
            "source":            "tactical_scan",
            "managed":           bool(wpkg),
            "managed_type":      (wpkg.get("type") if wpkg else None),
            "package_name":      wpkg["name"] if wpkg else None,
            "can_activate":      False,
            "update_available":  bool(wpkg and wpkg["name"] in tracked_outdated_custom),
            "os_managed":        False,
        })

    # Pass 2: winget_state Einträge die KEIN Tactical-Match hatten
    for wid, wstate in winget_state.items():
        if wid in matched_winget_ids:
            continue
        wpkg = winget_whitelist.get(wid)
        os_managed = is_os_managed(wid)
        avail = wstate.get("available_version")
        effective_avail = None if os_managed else avail
        items.append({
            "name":              wpkg["display_name"] if wpkg else wid,
            "winget_id":         wid,
            "installed_version": wstate.get("installed_version"),
            "available_version": effective_avail,
            "publisher":         wpkg.get("winget_publisher") if wpkg else (wid.split(".")[0] if "." in wid else None),
            "source":            "winget",
            "managed":           bool(wpkg),
            "managed_type":      "winget" if wpkg else None,
            "package_name":      wid if wpkg else None,
            "can_activate":      not wpkg and not os_managed,
            "update_available":  bool(effective_avail),
            "os_managed":        os_managed,
        })

    # Pass 3: custom- UND choco-Pakete aus agent_installations die NICHT
    # bereits über einen Tactical-Scan-Match in Pass 1 als managed gelandet
    # sind. Tritt auf wenn der User gerade ein Paket über Softshelf
    # installiert hat und Tactical's software-scan es noch nicht aufgegriffen
    # hat (Minuten bis Stunden), ODER wenn der Tactical-Display-Name nicht
    # ähnlich genug zum Paket-Namen ist um per Substring-Heuristik zu
    # matchen (z.B. choco 'FabrikamUCC' vs Tactical 'FABRIKAM UCC Client
    # v4.5.6'). Softshelf weiß durch sein eigenes Tracking immer
    # deterministisch was installiert ist.
    already_managed_pkgs = {
        i["package_name"] for i in items
        if i.get("package_name") and i.get("managed")
    }
    # tracked wurde bereits oben geladen (fuer _find_other_match Plausibilisierung)
    for t in tracked:
        pkg_name = t["package_name"]
        if pkg_name in already_managed_pkgs:
            continue
        ttype = t.get("type")
        if ttype not in ("custom", "choco"):
            continue
        # Whitelist-Row holen für display_name + Metadaten
        whitelist_row = next(
            (p for p in pkg_rows if p["name"] == pkg_name and (p.get("type") or "choco") == ttype),
            None,
        )
        if not whitelist_row:
            continue
        items.append({
            "name":              whitelist_row.get("display_name") or pkg_name,
            "winget_id":         None,
            "installed_version": t.get("version_label"),
            "available_version": None,
            "publisher":         None,
            "source":            "softshelf_tracking",
            "managed":           True,
            "managed_type":      ttype,
            "package_name":      pkg_name,
            "can_activate":      False,
            "update_available":  bool(t.get("outdated")),
            "os_managed":        False,
        })

    # Pass 4: Choco-State Enrichment für alle managed:choco Rows. Egal aus
    # welchem Pass die Row kam — wenn der Eintrag im agent_choco_state
    # existiert, gewinnen seine Versionen über die Substring-Heuristik vom
    # Tactical-Scan.
    for item in items:
        if item.get("managed_type") != "choco":
            continue
        pkg_name = item.get("package_name")
        if not pkg_name:
            continue
        cstate = choco_state.get(pkg_name.lower())
        if not cstate:
            continue
        cs_installed = cstate.get("installed_version")
        cs_avail = cstate.get("available_version")
        if cs_installed:
            item["installed_version"] = cs_installed
        if cs_avail:
            item["available_version"] = cs_avail
            item["update_available"] = True

    # Pass 5: choco_state Whitelist-Pakete die in keinem vorherigen Pass
    # aufgetaucht sind (extern installiert, nicht ueber Softshelf, kein
    # Tactical-Scan-Match). Case-insensitiver Lookup.
    already_pkg_names_lower = {
        (i.get("package_name") or "").lower() for i in items if i.get("managed")
    }
    # Auch Display-Namen sammeln um Duplikate mit unmanaged Tactical-Items zu vermeiden
    already_display_lower = {
        (i.get("name") or "").lower() for i in items
    }
    for pkg in other_whitelist:
        ptype = pkg.get("type") or "choco"
        if ptype != "choco":
            continue
        if pkg["name"].lower() in already_pkg_names_lower:
            continue
        cstate = choco_state.get(pkg["name"].lower())
        if not cstate:
            continue
        # Duplikat-Check: wenn Display-Name schon als unmanaged Item existiert,
        # das unmanaged Item zu managed upgraden statt neues hinzufuegen
        dn_lower = (pkg.get("display_name") or pkg["name"]).lower()
        existing = next((i for i in items if (i.get("name") or "").lower() == dn_lower and not i.get("managed")), None)
        if existing:
            existing["managed"] = True
            existing["managed_type"] = "choco"
            existing["package_name"] = pkg["name"]
            existing["installed_version"] = cstate.get("installed_version") or existing.get("installed_version")
            if cstate.get("available_version"):
                existing["available_version"] = cstate["available_version"]
                existing["update_available"] = True
            continue
        # Choco-Paket ist installiert aber war in keinem Pass
        items.append({
            "name":              pkg.get("display_name") or pkg["name"],
            "winget_id":         None,
            "installed_version": cstate.get("installed_version"),
            "available_version": cstate.get("available_version"),
            "publisher":         None,
            "source":            "choco",
            "managed":           True,
            "managed_type":      "choco",
            "package_name":      pkg["name"],
            "can_activate":      False,
            "update_available":  bool(cstate.get("available_version")),
            "os_managed":        False,
        })

    # Sortieren: Updates zuerst, dann managed, dann unmanaged, jeweils nach Name
    items.sort(key=lambda i: (
        0 if i["update_available"] else (1 if i["managed"] else 2),
        (i["name"] or "").lower(),
    ))

    scan_meta = await database.get_scan_meta(agent_id)
    return {
        "agent_id":       agent_id,
        "hostname":       agent["hostname"],
        "logged_in_user": agent.get("logged_in_user"),
        "tactical_error": tactical_error,
        "items":          items,
        "total":          len(items),
        "scan_meta":      scan_meta,
    }


# ── Profiles + Bulk-Install + Update-All ──────────────────────────────────────

_PROFILE_NAME_RE = re.compile(r"^[\w][\w \-]{0,59}$", re.UNICODE)


class ProfilePackageEntry(BaseModel):
    package_name: str = Field(min_length=1, max_length=200)
    version_pin: Optional[str] = Field(default=None, max_length=50)
    sort_order: int = Field(default=0, ge=0, le=9999)

    @field_validator("package_name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        # winget-IDs (Mozilla.Firefox) und choco-Namen (vscode) muessen beide
        # passen — wir benutzen denselben loose Pattern.
        if not _WINGET_ID_RE.fullmatch(v):
            raise ValueError("Ungueltiger Paketname")
        return v

    @field_validator("version_pin")
    @classmethod
    def _check_pin(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        if not _NO_CTRL_RE.fullmatch(v):
            raise ValueError("Version-Pin enthaelt Steuerzeichen")
        return v


class ProfileCreate(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    description: str = Field(default="", max_length=400)
    color: Optional[str] = Field(default=None, max_length=20)
    auto_update: bool = False
    packages: list[ProfilePackageEntry] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        v = v.strip()
        if not _PROFILE_NAME_RE.fullmatch(v):
            raise ValueError("Profil-Name max 60 Zeichen, nur Buchstaben/Ziffern/Leerzeichen/-/_")
        return v

    @field_validator("description")
    @classmethod
    def _check_desc(cls, v: str) -> str:
        if v and not _NO_CTRL_RE.fullmatch(v):
            raise ValueError("Beschreibung enthaelt Steuerzeichen")
        return v


class ProfileUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=60)
    description: Optional[str] = Field(default=None, max_length=400)
    color: Optional[str] = Field(default=None, max_length=20)
    auto_update: Optional[bool] = None
    packages: Optional[list[ProfilePackageEntry]] = None

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip()
        if not _PROFILE_NAME_RE.fullmatch(v):
            raise ValueError("Profil-Name max 60 Zeichen, nur Buchstaben/Ziffern/Leerzeichen/-/_")
        return v


class ProfileApplyBody(BaseModel):
    agent_ids: list[str] = Field(min_length=1, max_length=500)

    @field_validator("agent_ids")
    @classmethod
    def _check_ids(cls, v: list[str]) -> list[str]:
        for aid in v:
            if not _AGENT_ID_RE.fullmatch(aid):
                raise ValueError(f"Ungueltige Agent-ID: {aid!r}")
        return v


class ProfileUnassignBody(BaseModel):
    agent_ids: list[str] = Field(min_length=1, max_length=500)
    uninstall_packages: bool = False

    @field_validator("agent_ids")
    @classmethod
    def _check_ids(cls, v: list[str]) -> list[str]:
        for aid in v:
            if not _AGENT_ID_RE.fullmatch(aid):
                raise ValueError(f"Ungueltige Agent-ID: {aid!r}")
        return v


class BulkInstallBody(BaseModel):
    package_names: list[str] = Field(min_length=1, max_length=200)

    @field_validator("package_names")
    @classmethod
    def _check_names(cls, v: list[str]) -> list[str]:
        for n in v:
            if not _WINGET_ID_RE.fullmatch(n):
                raise ValueError(f"Ungueltiger Paketname: {n!r}")
        return v


async def _validate_profile_packages_exist(packages: list[ProfilePackageEntry]) -> list[dict]:
    """Verifiziert dass jedes Paket schon whitelistet ist und gibt die DB-Rows zurueck."""
    resolved = []
    for entry in packages:
        pkg = await database.get_package(entry.package_name)
        if not pkg:
            raise HTTPException(
                status_code=400,
                detail=f"Paket {entry.package_name!r} ist nicht in der Whitelist. "
                       f"Erst aktivieren, dann ins Profil aufnehmen.",
            )
        resolved.append(pkg)
    return resolved


async def _agent_state_snapshot(agent_id: str) -> tuple[dict, dict, set[str], list[str]]:
    """Cacht winget+choco-State + tracked-installations + Tactical Software-
    Scan fuer einen Agent.

    Returns:
      (winget_state, choco_state, tracked_set, tactical_sw_names_lower)

    tactical_sw_names_lower enthaelt die lowercased DisplayNames aus dem
    Tactical Software-Scan — damit koennen Custom/Choco-Pakete auch dann
    als installiert erkannt werden wenn sie nicht ueber Softshelf deployed
    wurden (z.B. manuell oder per GPO installiert).
    """
    winget_state = await database.get_agent_winget_state(agent_id)
    choco_state = await database.get_agent_choco_state(agent_id)
    tracked = {t["package_name"] for t in await database.get_agent_installations(agent_id)}

    # Tactical Software-Scan (best-effort, timeout-tolerant)
    tactical_names: list[str] = []
    try:
        tactical = get_rmm_client()
        sw = await tactical.get_installed_software(agent_id)
        tactical_names = [(s.get("name") or "").lower() for s in sw]
    except Exception:
        pass

    return winget_state, choco_state, tracked, tactical_names


def _is_package_satisfied(
    pkg: dict,
    version_pin: str | None,
    winget_state: dict,
    choco_state: dict,
    tracked: set[str],
    tactical_sw_names: list[str] | None = None,
) -> bool:
    """True wenn das Paket bereits in der gewuenschten Form auf dem Agent
    installiert ist und der Profile-Apply nichts dispatchen muss.

    Logik:
      - version_pin gesetzt: nur skip wenn installed_version == pin
      - winget/choco im scan-state mit installed_version: skip
      - in agent_installations (tracked): skip
      - detection_name matched im Tactical Software-Scan: skip
      - sonst: False (= dispatch)
    """
    name = pkg["name"]
    ptype = pkg.get("type") or "choco"

    if ptype == "winget":
        st = winget_state.get(name)
        if st:
            inst = (st.get("installed_version") or "").strip()
            avail = (st.get("available_version") or "").strip()
            # versions_equivalent statt String-== : trailing-zero/locale-Suffix
            # tolerant ("11.0.27.0 (de_de)" == "11.0.27"), sonst dispatcht der
            # Profile-Apply das Paket jede Nacht neu (False-Outdated).
            if version_pin:
                return winget_catalog.versions_equivalent(inst, version_pin)
            if inst and (not avail or winget_catalog.versions_equivalent(inst, avail)):
                return True
            return False
        if name in tracked:
            return True

    elif ptype == "choco":
        st = choco_state.get(name)
        if st:
            inst = (st.get("installed_version") or "").strip()
            avail = (st.get("available_version") or "").strip()
            # versions_equivalent statt String-== : trailing-zero/locale-Suffix
            # tolerant ("11.0.27.0 (de_de)" == "11.0.27"), sonst dispatcht der
            # Profile-Apply das Paket jede Nacht neu (False-Outdated).
            if version_pin:
                return winget_catalog.versions_equivalent(inst, version_pin)
            if inst and (not avail or winget_catalog.versions_equivalent(inst, avail)):
                return True
            return False
        if name in tracked:
            return True

    else:  # custom
        if name in tracked:
            return True

    # Fallback: detection_name gegen Tactical Software-Scan matchen
    if tactical_sw_names and not version_pin:
        det = (pkg.get("detection_name") or "").lower()
        if det and any(det in n for n in tactical_sw_names):
            return True
        # Choco: Paketname als Substring im DisplayName
        if ptype == "choco" and any(name.lower() in n for n in tactical_sw_names):
            return True

    return False


@router.get("/admin/api/profiles", dependencies=[Depends(_require_admin)])
async def list_profiles_endpoint():
    return {"profiles": await database.list_profiles()}


@router.get("/admin/api/profiles/{profile_id}", dependencies=[Depends(_require_admin)])
async def get_profile_endpoint(profile_id: int):
    profile = await database.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")
    profile["agents"] = await database.get_agents_for_profile(profile_id)
    return profile


@router.post("/admin/api/profiles", dependencies=[Depends(_require_admin)])
async def create_profile_endpoint(body: ProfileCreate, request: Request):
    if await database.get_profile_by_name(body.name):
        raise HTTPException(status_code=409, detail=f"Profil {body.name!r} existiert bereits")
    await _validate_profile_packages_exist(body.packages)
    try:
        profile_id = await database.create_profile(
            body.name, body.description, body.color, auto_update=body.auto_update,
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Profil konnte nicht angelegt werden: {e}")
    if body.packages:
        await database.set_profile_packages(
            profile_id,
            [p.model_dump() for p in body.packages],
        )
    user = await _require_admin(request)
    await database.log_audit_event(
        "profile_created",
        actor=user.get("username"),
        details={"profile_id": profile_id, "name": body.name,
                 "package_count": len(body.packages)},
    )
    return {"ok": True, "profile_id": profile_id}


@router.patch("/admin/api/profiles/{profile_id}", dependencies=[Depends(_require_admin)])
async def update_profile_endpoint(profile_id: int, body: ProfileUpdate, request: Request):
    """Updated Profil-Meta und/oder Pakete. Bei Paket-Aenderung: Auto-Propagation
    an alle bereits assignete Agents fuer NEU hinzugefuegte Pakete."""
    profile = await database.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")

    if body.name is not None and body.name.lower() != profile["name"].lower():
        clash = await database.get_profile_by_name(body.name)
        if clash and clash["id"] != profile_id:
            raise HTTPException(status_code=409, detail=f"Profil {body.name!r} existiert bereits")

    await database.update_profile_meta(
        profile_id, name=body.name, description=body.description, color=body.color,
        auto_update=body.auto_update,
    )

    added: set[str] = set()
    if body.packages is not None:
        await _validate_profile_packages_exist(body.packages)
        added, _removed = await database.set_profile_packages(
            profile_id, [p.model_dump() for p in body.packages],
        )

    user = await _require_admin(request)
    await database.log_audit_event(
        "profile_updated",
        actor=user.get("username"),
        details={"profile_id": profile_id, "added": sorted(added)},
    )

    # Auto-Propagation: neu hinzugefuegte Pakete sofort auf alle assigned
    # Agents installieren — mit Smart-Skip wenn das Paket dort schon im
    # gewuenschten State steht.
    propagated = 0
    skipped_existing = 0
    if added:
        agents = await database.get_agents_for_profile(profile_id)
        profile_now = await database.get_profile(profile_id)
        pin_by_name = {pp["package_name"]: pp.get("version_pin")
                       for pp in profile_now["packages"]}
        for ag in agents:
            wstate, cstate, tracked, tsw = await _agent_state_snapshot(ag["agent_id"])
            to_install: list[tuple[dict, str | None]] = []
            for pkg_name in added:
                pkg = await database.get_package(pkg_name)
                if not pkg:
                    continue
                pin = pin_by_name.get(pkg_name)
                if _is_package_satisfied(pkg, pin, wstate, cstate, tracked, tsw):
                    skipped_existing += 1
                    continue
                to_install.append((pkg, pin))
                propagated += 1
            if to_install:
                _spawn_bg(_apply_profile_sequential(ag["agent_id"], ag["hostname"], to_install))
        if propagated or skipped_existing:
            await database.log_audit_event(
                "profile_propagated",
                actor=user.get("username"),
                details={"profile_id": profile_id,
                         "added_packages": sorted(added),
                         "agents_affected": len(agents),
                         "dispatches": propagated,
                         "skipped_already_installed": skipped_existing},
            )

    return {
        "ok": True,
        "propagated_dispatches": propagated,
        "skipped_already_installed": skipped_existing,
    }


async def _run_profile_autoupdate(profile_id: int, actor: str = "scheduler") -> dict:
    """Iteriert ein Profil + alle assigned Agents und dispatched Updates fuer
    Pakete die outdated sind. Smart-Skip via _is_package_satisfied damit
    bereits-aktuelle Pakete kein Tactical-Round-Trip kosten.

    Returns Stats-Dict; auch im Audit-Log gelogged.
    """
    from routes.install import dispatch_install_for_agent

    profile = await database.get_profile(profile_id)
    if not profile or not profile.get("auto_update"):
        return {"profile_id": profile_id, "skipped_reason": "not auto_update"}
    packages = profile.get("packages") or []
    if not packages:
        await database.mark_profile_auto_update_run(profile_id)
        return {"profile_id": profile_id, "skipped_reason": "no packages"}

    agents = await database.get_agents_for_profile(profile_id)
    if not agents:
        await database.mark_profile_auto_update_run(profile_id)
        return {"profile_id": profile_id, "skipped_reason": "no assigned agents"}

    queued = 0
    skipped = 0
    for ag in agents:
        wstate, cstate, tracked, tsw = await _agent_state_snapshot(ag["agent_id"])
        to_install: list[tuple[dict, str | None]] = []
        for pp in packages:
            pkg = await database.get_package(pp["package_name"])
            if not pkg:
                continue
            pin = pp.get("version_pin")
            if _is_package_satisfied(pkg, pin, wstate, cstate, tracked, tsw):
                skipped += 1
                continue
            to_install.append((pkg, pin))
            queued += 1
        if to_install:
            _spawn_bg(_apply_profile_sequential(ag["agent_id"], ag["hostname"], to_install))

    await database.mark_profile_auto_update_run(profile_id)
    await database.log_audit_event(
        "profile_autoupdate_run",
        actor=actor,
        details={
            "profile_id": profile_id,
            "name": profile["name"],
            "agents": len(agents),
            "packages": len(packages),
            "queued": queued,
            "skipped_already_current": skipped,
            "failed": failed,
        },
    )
    logger.info(
        "Profile auto-update %s: agents=%d queued=%d skipped=%d failed=%d",
        profile["name"], len(agents), queued, skipped, failed,
    )
    return {
        "profile_id": profile_id,
        "agents": len(agents),
        "queued": queued,
        "skipped_already_current": skipped,
        "failed": failed,
    }


async def run_all_profile_autoupdates() -> dict:
    """Iteriert alle auto_update=1 Profile. Wird vom APScheduler nightly + vom
    Admin manuell via POST /admin/api/profiles/run-autoupdate-all gerufen."""
    profiles = await database.list_auto_update_profiles()
    results = []
    for p in profiles:
        try:
            r = await _run_profile_autoupdate(p["id"], actor="scheduler")
            results.append(r)
        except Exception as e:
            logger.exception("auto-update failed for profile %s: %s", p["id"], e)
            results.append({"profile_id": p["id"], "error": str(e)})
    return {"profile_count": len(profiles), "results": results}


@router.post("/admin/api/profiles/{profile_id}/run-autoupdate",
             dependencies=[Depends(_require_admin)])
async def run_profile_autoupdate_endpoint(profile_id: int, request: Request):
    """Manueller Trigger fuer den Auto-Update-Job eines einzelnen Profils.
    Funktioniert auch wenn auto_update=0 — explizit getriggert ueberschreibt
    den Flag-Check."""
    profile = await database.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")
    user = await _require_admin(request)

    # Temporaer auto_update simulieren: wenn Flag nicht gesetzt, bypass-aware
    # _run_profile_autoupdate macht das via direktem Aufruf der inneren Logik.
    from routes.install import dispatch_install_for_agent

    packages = profile.get("packages") or []
    if not packages:
        return {"ok": True, "queued": 0, "message": "Profil hat keine Pakete"}
    agents = await database.get_agents_for_profile(profile_id)
    if not agents:
        return {"ok": True, "queued": 0, "message": "Profil ist keinen Clients zugewiesen"}

    queued = 0
    skipped = 0
    failed = 0
    for ag in agents:
        wstate, cstate, tracked, tsw = await _agent_state_snapshot(ag["agent_id"])
        for pp in packages:
            pkg = await database.get_package(pp["package_name"])
            if not pkg:
                continue
            pin = pp.get("version_pin")
            if _is_package_satisfied(pkg, pin, wstate, cstate, tracked, tsw):
                skipped += 1
                continue
            try:
                await dispatch_install_for_agent(
                    ag["agent_id"], ag["hostname"], pkg, version_pin=pin,
                    queue_if_offline=True,
                    triggered_by=f"profile:{profile_id}",
                )
                queued += 1
            except HTTPException as e:
                failed += 1
                logger.warning(
                    "manual auto-update dispatch failed agent=%s pkg=%s: %s",
                    ag["agent_id"], pp["package_name"], e.detail,
                )

    await database.mark_profile_auto_update_run(profile_id)
    await database.log_audit_event(
        "profile_autoupdate_run",
        actor=user.get("username"),
        details={
            "profile_id": profile_id,
            "name": profile["name"],
            "manual_trigger": True,
            "agents": len(agents),
            "packages": len(packages),
            "queued": queued,
            "skipped_already_current": skipped,
            "failed": failed,
        },
    )
    return {
        "ok": True,
        "queued": queued,
        "skipped_already_current": skipped,
        "failed": failed,
        "agents": len(agents),
    }


@router.delete("/admin/api/profiles/{profile_id}", dependencies=[Depends(_require_admin)])
async def delete_profile_endpoint(profile_id: int, request: Request):
    profile = await database.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")
    await database.delete_profile(profile_id)
    user = await _require_admin(request)
    await database.log_audit_event(
        "profile_deleted",
        actor=user.get("username"),
        details={"profile_id": profile_id, "name": profile["name"]},
    )
    return {"ok": True}


_PROFILE_POLL_INTERVAL = 5   # Sekunden zwischen Completion-Checks
_PROFILE_MAX_WAIT = 900      # 15min — genug fuer grosse Pakete (Office, CAD-Suiten)


async def _apply_profile_sequential(agent_id: str, hostname: str,
                                     packages_to_install: list[tuple[dict, str | None]]):
    """Background-Task: installiert Pakete sequentiell auf einem Agent.
    Wartet nach jedem Dispatch bis die Aktion in action_log abgeschlossen
    ist (success/error) bevor das naechste Paket gestartet wird.
    Kein starrer Timer — reagiert auf tatsaechliche Completion."""
    from routes.install import dispatch_install_for_agent
    for pkg, pin in packages_to_install:
        try:
            result = await dispatch_install_for_agent(
                agent_id, hostname, pkg, version_pin=pin, queue_if_offline=True,
                triggered_by="profile:apply",
            )
            if result.get("queued"):
                logger.info(
                    "profile sequential: %s offline — pkg %s queued (log %s), skip wait",
                    agent_id[:12], pkg.get("name"), result.get("log_id"),
                )
                continue
        except Exception as e:
            logger.warning(
                "Profile sequential install failed agent=%s pkg=%s: %s",
                agent_id, pkg.get("name"), e,
            )
            continue
        # Auf Completion warten — Timeout pro Paket (Default 120s + 60s Puffer)
        pkg_timeout = (pkg.get("install_timeout") or 120) + 60
        max_wait = max(pkg_timeout, _PROFILE_MAX_WAIT)
        waited = 0
        while waited < max_wait:
            await asyncio.sleep(_PROFILE_POLL_INTERVAL)
            waited += _PROFILE_POLL_INTERVAL
            entries = await database.get_action_log(
                agent_id=agent_id, package_name=pkg["name"], limit=1,
            )
            if entries and entries[0]["status"] not in ("pending", "running"):
                break


@router.post("/admin/api/profiles/{profile_id}/apply", dependencies=[Depends(_require_admin)])
async def apply_profile_endpoint(profile_id: int, body: ProfileApplyBody, request: Request):
    """Assign Profil zu N Agents UND dispatch Installs sequentiell pro Agent.
    Pakete werden nacheinander installiert (45s Delay) statt alle gleichzeitig,
    damit der Agent nicht ueberlastet wird."""

    profile = await database.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")
    if not profile["packages"]:
        raise HTTPException(
            status_code=400,
            detail="Profil hat keine Pakete — nichts zu installieren",
        )

    user = await _require_admin(request)
    queued = 0
    skipped_existing = 0
    failed_agents = []
    for agent_id in body.agent_ids:
        try:
            agent = await _resolve_agent(agent_id)
        except HTTPException:
            failed_agents.append(agent_id)
            continue
        await database.assign_profile_to_agent(
            agent_id, profile_id, assigned_by=user.get("username"),
        )
        wstate, cstate, tracked, tsw = await _agent_state_snapshot(agent_id)
        to_install: list[tuple[dict, str | None]] = []
        for pp in profile["packages"]:
            pkg = await database.get_package(pp["package_name"])
            if not pkg:
                continue
            pin = pp.get("version_pin")
            if _is_package_satisfied(pkg, pin, wstate, cstate, tracked, tsw):
                skipped_existing += 1
                continue
            to_install.append((pkg, pin))
            queued += 1

        if to_install:
            _spawn_bg(_apply_profile_sequential(agent_id, agent["hostname"], to_install))

    await database.log_audit_event(
        "profile_applied",
        actor=user.get("username"),
        details={"profile_id": profile_id, "name": profile["name"],
                 "agent_ids": body.agent_ids, "queued": queued,
                 "skipped_already_installed": skipped_existing,
                 "failed_agents": failed_agents},
    )
    return {"ok": True, "queued": queued, "agents": len(body.agent_ids),
            "skipped_already_installed": skipped_existing,
            "failed_agents": failed_agents}


@router.post("/admin/api/profiles/{profile_id}/unassign", dependencies=[Depends(_require_admin)])
async def unassign_profile_endpoint(profile_id: int, body: ProfileUnassignBody, request: Request):
    """Loescht die Profil-Zuweisung von N Agents.

    Wenn `uninstall_packages=True` wird zusaetzlich fuer jedes Profil-Paket
    auf jedem Agent ein Uninstall-Dispatch gefeuert. Ohne den Flag bleiben
    die installierten Pakete auf den Agents — nur die Assignment-Verbindung
    geht weg. Audit unterscheidet die zwei Faelle.
    """
    from routes.install import dispatch_uninstall_for_agent

    profile = await database.get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")

    user = await _require_admin(request)
    removed = 0
    uninstalls_queued = 0
    failed = []

    for agent_id in body.agent_ids:
        try:
            agent = await _resolve_agent(agent_id)
        except HTTPException:
            failed.append(agent_id)
            continue

        if body.uninstall_packages and profile.get("packages"):
            for pp in profile["packages"]:
                pkg = await database.get_package(pp["package_name"])
                if not pkg:
                    continue
                try:
                    await dispatch_uninstall_for_agent(agent_id, agent["hostname"], pkg, triggered_by=f"profile:{profile_id}")
                    uninstalls_queued += 1
                except HTTPException as e:
                    logger.warning(
                        "Profile unassign uninstall failed agent=%s pkg=%s: %s",
                        agent_id, pp["package_name"], e.detail,
                    )

        if await database.unassign_profile_from_agent(agent_id, profile_id):
            removed += 1

    await database.log_audit_event(
        "profile_unassigned",
        actor=user.get("username"),
        details={
            "profile_id": profile_id,
            "agent_ids": body.agent_ids,
            "removed": removed,
            "with_uninstall": body.uninstall_packages,
            "uninstalls_queued": uninstalls_queued,
            "failed_agents": failed,
        },
    )
    return {
        "ok": True,
        "removed": removed,
        "uninstalls_queued": uninstalls_queued,
        "failed_agents": failed,
    }


@router.get("/admin/api/agents/{agent_id}/profiles", dependencies=[Depends(_require_admin)])
async def list_agent_profiles_endpoint(agent_id: str):
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    return {"profiles": await database.list_agent_profiles(agent_id)}


@router.post("/admin/api/agents/{agent_id}/install-bulk", dependencies=[Depends(_require_admin)])
async def bulk_install_on_agent(agent_id: str, body: BulkInstallBody):
    """Mehrere Pakete in einem Rutsch auf einem Agent installieren — der gleiche
    Type-Dispatch wie der Einzel-Install pro Paket, nur N-fach."""
    from routes.install import dispatch_install_for_agent

    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    agent = await _resolve_agent(agent_id)

    queued = 0
    skipped = []
    for pkg_name in body.package_names:
        pkg = await database.get_package(pkg_name)
        if not pkg:
            skipped.append(pkg_name)
            continue
        try:
            await dispatch_install_for_agent(agent_id, agent["hostname"], pkg, triggered_by="admin:bulk-install")
            queued += 1
        except HTTPException as e:
            logger.warning("Bulk-install dispatch failed pkg=%s: %s", pkg_name, e.detail)
            skipped.append(pkg_name)

    return {"ok": True, "queued": queued, "skipped": skipped, "agent": agent["hostname"]}


async def _queue_agent_updates(
    agent_id: str, hostname: str, items: list[dict], trig: str,
) -> tuple[list[str], list[str]]:
    """Reiht die Update-Items eines Agents (database.get_pending_updates) ein.

    - freigegebene Pakete (winget/choco/eigene): normaler Install-Pfad, der
      selbst upgrade statt install waehlt
    - nicht freigegebene winget-Programme: ad-hoc `winget upgrade --id`
    Beides laeuft ueber die Warteschlange, also nacheinander; die Prioritaet
    folgt aus trig (admin: interaktiv, bulk: hinter Einzelaktionen).
    Rueckgabe (eingereiht, uebersprungen mit Grund)."""
    from routes.install import dispatch_install_for_agent, _check_winget_id
    import action_queue

    queued: list[str] = []
    skipped: list[str] = []
    for it in items:
        name = it.get("name") or it.get("package_name") or it.get("winget_id")
        try:
            if it.get("managed") and it.get("package_name"):
                pkg = await database.get_package(it["package_name"])
                if not pkg:
                    skipped.append(f"{name}: nicht mehr freigegeben")
                    continue
                r = await dispatch_install_for_agent(agent_id, hostname, pkg, triggered_by=trig)
            elif it.get("winget_id"):
                wid = _check_winget_id(it["winget_id"])
                r = await action_queue.enqueue(
                    agent_id, hostname,
                    {"name": wid, "display_name": name, "type": "winget"},
                    "upgrade", priority=database.priority_for(trig),
                    triggered_by=trig, request={"adhoc": True},
                )
            else:
                skipped.append(f"{name}: keine Update-Quelle")
                continue
        except HTTPException as e:
            skipped.append(f"{name}: {e.detail}")
            continue
        if r.get("duplicate"):
            skipped.append(f"{name}: bereits offen")
        else:
            queued.append(name)
    if skipped:
        logger.info("update-all %s: uebersprungen: %s", hostname, "; ".join(skipped))
    return queued, skipped


@router.post("/admin/api/agents/{agent_id}/update-all", dependencies=[Depends(_require_admin)])
async def update_all_on_agent(agent_id: str, admin: dict = Depends(_require_admin)):
    """Alle Updates dieses Agents einreihen.

    Liste aus database.get_pending_updates — dieselbe, die die Update-
    Uebersicht auf der Startseite zaehlt und das Banner im Agent-Detail
    zeigt (get_agent_software rechnet nach denselben Regeln). Pakete mit
    gestaffeltem Rollout sind hier eingeschlossen: der Admin entscheidet
    fuer genau diesen Rechner."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    agent = await _resolve_agent(agent_id)
    hostname = agent["hostname"]
    trig = f"admin:{(admin or {}).get('username') or 'admin'}"

    items = (await database.get_pending_updates(agent_id)).get(agent_id, [])
    queued, skipped = await _queue_agent_updates(agent_id, hostname, items, trig)

    msg = f"{len(queued)} Update{'' if len(queued) == 1 else 's'} eingereiht"
    if skipped:
        msg += f", {len(skipped)} übersprungen"
    return {"ok": True, "queued": len(queued), "packages": queued,
            "skipped": skipped, "message": msg, "agent": hostname}


@router.get("/admin/api/updates-overview", dependencies=[Depends(_require_admin)])
async def updates_overview():
    """Offene Updates pro Rechner fuer die Startseite. Nur DB, kein RMM-
    Aufruf. Nur Rechner mit mindestens einem Update, meiste zuerst."""
    pending = await database.get_pending_updates()
    open_counts = await database.get_open_action_counts()
    agents = {a["agent_id"]: a for a in await database.get_agents()}
    rows = []
    for aid, items in pending.items():
        a = agents.get(aid)
        if not a:
            continue
        managed = sum(1 for i in items if i["managed"])
        rows.append({
            "agent_id":     aid,
            "hostname":     a.get("hostname") or aid,
            "ring":         a.get("ring") or 3,
            "last_seen":    a.get("last_seen"),
            "count":        len(items),
            "managed":      managed,
            "unmanaged":    len(items) - managed,
            "staged":       sum(1 for i in items if i["managed"] and i["staged"]),
            "open_actions": open_counts.get(aid, 0),
            "items": [
                {"name": i["name"], "managed": i["managed"], "staged": i["staged"],
                 "kind": i["kind"], "installed_version": i["installed_version"],
                 "available_version": i["available_version"]}
                for i in items
            ],
        })
    rows.sort(key=lambda r: (-r["count"], (r["hostname"] or "").lower()))
    return {
        "agents": rows,
        "total_agents":  len(rows),
        "total_updates": sum(r["count"] for r in rows),
        "total_staged":  sum(r["staged"] for r in rows),
    }


async def _update_all_agents_bg(plan: list[tuple[str, str, list[dict]]], trig: str) -> None:
    queued_total = 0
    skipped_total = 0
    for agent_id, hostname, items in plan:
        try:
            queued, skipped = await _queue_agent_updates(agent_id, hostname, items, trig)
            queued_total += len(queued)
            skipped_total += len(skipped)
        except Exception:
            logger.exception("update-all-agents: %s fehlgeschlagen", hostname)
    logger.info("update-all-agents: %d Updates auf %d Rechnern eingereiht, %d uebersprungen",
                queued_total, len(plan), skipped_total)


@router.post("/admin/api/update-all-agents", dependencies=[Depends(_require_admin)])
async def update_all_agents(admin: dict = Depends(_require_admin)):
    """Alle offenen Updates auf allen Rechnern einreihen (Startseite).

    Pakete mit gestaffeltem Rollout bleiben aussen vor — die laufen weiter
    ueber die Ringe. Das Einreihen laeuft im Hintergrund (pro Rechner ein
    Online-Check beim Anstossen der Warteschlange); die Antwort nennt, was
    eingereiht wird. Prioritaet bulk: Einzelaktionen und Kiosk-Klicks
    laufen vor."""
    user = (admin or {}).get("username") or "admin"
    trig = f"bulk:{user}"
    pending = await database.get_pending_updates()
    agents = {a["agent_id"]: a for a in await database.get_agents()}
    plan: list[tuple[str, str, list[dict]]] = []
    staged_skipped = 0
    for aid, items in pending.items():
        a = agents.get(aid)
        if not a:
            continue
        todo = [i for i in items if not (i["managed"] and i["staged"])]
        staged_skipped += len(items) - len(todo)
        if todo:
            plan.append((aid, a.get("hostname") or aid, todo))
    plan.sort(key=lambda p: (p[1] or "").lower())
    n_updates = sum(len(p[2]) for p in plan)
    if plan:
        _spawn_bg(_update_all_agents_bg(plan, trig))
    logger.info("update-all-agents von %s: %d Updates auf %d Rechnern, %d Rollout-Pakete ausgelassen",
                user, n_updates, len(plan), staged_skipped)
    msg = (f"{n_updates} Update{'' if n_updates == 1 else 's'} auf {len(plan)} "
           f"Rechner{'' if len(plan) == 1 else 'n'} werden eingereiht")
    if staged_skipped:
        msg += f", {staged_skipped} mit Rollout ausgelassen"
    return {"ok": True, "agents": len(plan), "updates": n_updates,
            "staged_skipped": staged_skipped, "message": msg}


# ── Windows-Updates (Stand aus dem RMM, siehe winupdate_sync.py) ─────────────
# Das RMM verwaltet Freigabe, Zeitplan und Neustart selbst. Softshelf zeigt den
# Stand der registrierten Agents und stoesst Suche/Installation an. Beides ist
# im RMM fire-and-forget; das Ergebnis holt ein verzoegerter Abgleich.

_WU_PERMISSION_HINT = (
    "Dem RMM-API-Key fehlt die Berechtigung 'Manage Windows Updates'."
)


def _wu_actor(admin: dict | None) -> str:
    return (admin or {}).get("username") or "admin"


async def _wu_flags() -> dict[str, dict] | None:
    try:
        return await get_rmm_client().get_agent_patch_flags()
    except Exception as e:
        logger.warning("winupdates: RMM-Agentliste nicht abrufbar: %s", e)
        return None


async def _wu_agent_or_404(agent_id: str) -> dict:
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    agent = await database.get_agent(agent_id)
    if not agent or await database.is_agent_banned(agent_id):
        raise HTTPException(status_code=404, detail="Agent nicht gefunden")
    return agent


@router.get("/admin/api/winupdates", dependencies=[Depends(_require_admin)])
async def winupdates_overview():
    """Pro registriertem Agent: offene (= freigegebene, nicht installierte)
    Windows-Updates nach Schweregrad, noch nicht freigegebene, fehlgeschlagene,
    letzte Installation, Neustart noetig, RMM-Status."""
    rows = await database.get_winupdates_overview()
    flags = await _wu_flags()
    last = await database.get_winupdate_last_sync()
    if not last:
        permission = "unknown"
    elif last.get("status") == "forbidden":
        permission = "missing"
    else:
        permission = "ok"
    totals = {"agents": len(rows), "agents_open": 0, "updates_open": 0,
              "critical": 0, "failed": 0, "needs_reboot": 0, "missed": 0, "pending": 0}
    # Freigabe-Regeln: Agents mit gleicher Patch-Einstellung zusammenfassen
    policies: dict[str, dict] = {}
    for r in rows:
        f = (flags or {}).get(r["agent_id"])
        r["rmm_status"] = f["status"] if f else None
        r["needs_reboot"] = bool(f and f["needs_reboot"])
        r["patches_pending"] = bool(f and f["patches_pending"])
        sched = winupdate_sync.schedule_state(r)
        for k in ("patch_policy", "approved_open_since", "rmm_timezone"):
            r.pop(k, None)
        r.update(sched)
        if r["open"]:
            totals["agents_open"] += 1
        totals["updates_open"] += r["open"]
        totals["pending"] += r["pending"]
        totals["critical"] += r["critical"]
        totals["failed"] += r["failed"]
        if r["needs_reboot"]:
            totals["needs_reboot"] += 1
        if r["missed"]:
            totals["missed"] += 1
        if sched["policy"] is not None:
            key = json.dumps(sched["policy"], sort_keys=True)
            g = policies.setdefault(key, {
                "policy": sched["policy"], "agents": 0, "missed": 0, "next_slot": None})
            g["agents"] += 1
            g["missed"] += 1 if r["missed"] else 0
            ns = r["next_slot"]
            if ns and (g["next_slot"] is None or ns < g["next_slot"]):
                g["next_slot"] = ns
    return {
        "permission": permission,
        "rmm_available": flags is not None,
        "syncing": winupdate_sync.is_running(),
        "last_sync_at": last.get("synced_at") if last else None,
        "agents": rows,
        "totals": totals,
        "policies": sorted(policies.values(), key=lambda g: -g["agents"]),
        "policy_unknown": sum(1 for r in rows if r["policy"] is None),
    }


@router.get("/admin/api/winupdates/by-update", dependencies=[Depends(_require_admin)])
async def winupdates_by_update():
    """Offene Updates ueber alle registrierten Agents, gruppiert nach KB."""
    return {"updates": await database.get_winupdates_by_kb()}


@router.get("/admin/api/winupdates/agent/{agent_id}", dependencies=[Depends(_require_admin)])
async def winupdates_agent(agent_id: str):
    agent = await _wu_agent_or_404(agent_id)
    flags = await _wu_flags()
    f = (flags or {}).get(agent_id)
    meta = await database.get_winupdate_meta(agent_id) or {}
    updates = await database.get_agent_winupdates(agent_id)
    approved_open = [u for u in updates
                     if not u["installed"] and u.get("action") == "approve"]
    sched = winupdate_sync.schedule_state({
        "patch_policy": meta.get("patch_policy"),
        "rmm_timezone": meta.get("rmm_timezone"),
        "rmm_installed_at": meta.get("rmm_installed_at"),
        "approved_open": len(approved_open),
        "approved_open_since": min(
            (u["approved_at"] for u in approved_open if u.get("approved_at")), default=None),
    })
    meta.pop("patch_policy", None)
    return {
        "agent_id": agent_id,
        "hostname": agent.get("hostname"),
        "meta": meta,
        "rmm_status": f["status"] if f else None,
        "needs_reboot": bool(f and f["needs_reboot"]),
        "schedule": sched,
        "updates": updates,
    }


@router.post("/admin/api/winupdates/sync", dependencies=[Depends(_require_admin)])
async def winupdates_sync_all():
    """Abgleich aller Agents sofort starten (laeuft im Hintergrund)."""
    if winupdate_sync.is_running():
        return {"ok": True, "started": False, "message": "Abgleich läuft bereits"}
    _spawn_bg(winupdate_sync.run_sync())
    return {"ok": True, "started": True, "message": "Abgleich gestartet"}


@router.post("/admin/api/winupdates/agent/{agent_id}/sync", dependencies=[Depends(_require_admin)])
async def winupdates_sync_agent(agent_id: str):
    """Einen Agent sofort abgleichen (ein RMM-Call, synchron)."""
    await _wu_agent_or_404(agent_id)
    status = await winupdate_sync.sync_agent(agent_id)
    if status == "forbidden":
        raise HTTPException(status_code=502, detail=_WU_PERMISSION_HINT)
    if status != "ok":
        raise HTTPException(status_code=502, detail=f"Abgleich fehlgeschlagen ({status})")
    return {"ok": True}


async def _wu_trigger(agent_id: str, action: str, actor: str) -> None:
    """Suche/Installation im RMM ausloesen. Wirft HTTPException mit lesbarem
    Grund. Merkt die Aktion und plant den Nach-Abgleich."""
    tc = get_rmm_client()
    try:
        if action == "scan":
            await tc.scan_winupdates(agent_id)
        else:
            await tc.install_winupdates(agent_id)
    except RMMPermissionError:
        raise HTTPException(status_code=502, detail=_WU_PERMISSION_HINT)
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        logger.warning("winupdates %s %s: HTTP %s", action, agent_id[:12], code)
        raise HTTPException(status_code=502, detail=f"RMM antwortet mit HTTP {code}")
    except Exception:
        logger.exception("winupdates %s %s fehlgeschlagen", action, agent_id[:12])
        raise HTTPException(status_code=502, detail="RMM nicht erreichbar")
    await database.record_winupdate_action(agent_id, action, actor)
    delays = winupdate_sync.SCAN_RESYNC_S if action == "scan" else winupdate_sync.INSTALL_RESYNC_S
    _spawn_bg(winupdate_sync.resync_later(agent_id, delays))


async def _wu_require_online(agent_id: str) -> None:
    """Das RMM schickt Suche/Installation ohne Zustellgarantie — an einen
    Offline-Agent geht der Befehl verloren. Deshalb vorher pruefen."""
    flags = await _wu_flags()
    if flags is None:
        return  # RMM-Liste nicht lesbar → der eigentliche Call meldet den Fehler
    f = flags.get(agent_id)
    if not f:
        raise HTTPException(status_code=409, detail="Rechner ist im RMM nicht bekannt")
    if f["status"] != "online":
        raise HTTPException(status_code=409, detail="Rechner ist im RMM nicht online")


@router.post("/admin/api/winupdates/agent/{agent_id}/scan", dependencies=[Depends(_require_admin)])
async def winupdates_scan(agent_id: str, admin: dict = Depends(_require_admin)):
    agent = await _wu_agent_or_404(agent_id)
    await _wu_require_online(agent_id)
    await _wu_trigger(agent_id, "scan", _wu_actor(admin))
    return {"ok": True, "message": f"{agent['hostname']}: Update-Suche gestartet"}


@router.post("/admin/api/winupdates/agent/{agent_id}/install", dependencies=[Depends(_require_admin)])
async def winupdates_install(agent_id: str, admin: dict = Depends(_require_admin)):
    agent = await _wu_agent_or_404(agent_id)
    await _wu_require_online(agent_id)
    await _wu_trigger(agent_id, "install", _wu_actor(admin))
    logger.info("winupdates install auf %s von %s", agent["hostname"], _wu_actor(admin))
    return {"ok": True, "message": f"{agent['hostname']}: Installation gestartet"}


async def _wu_install_all_bg(targets: list[tuple[str, str]], actor: str) -> None:
    done = 0
    for agent_id, hostname in targets:
        try:
            await _wu_trigger(agent_id, "install", actor)
            done += 1
        except HTTPException as e:
            logger.warning("winupdates install-all: %s: %s", hostname, e.detail)
            if e.detail == _WU_PERMISSION_HINT:
                break
        await asyncio.sleep(0.5)
    logger.info("winupdates install-all von %s: %d von %d Rechnern gestartet",
                actor, done, len(targets))


@router.post("/admin/api/winupdates/install-all", dependencies=[Depends(_require_admin)])
async def winupdates_install_all(admin: dict = Depends(_require_admin)):
    """Installation auf allen registrierten Agents mit offenen Updates, die im
    RMM online sind. Offline-Rechner werden ausgelassen (siehe _wu_require_online)."""
    flags = await _wu_flags()
    if flags is None:
        raise HTTPException(status_code=502, detail="RMM-Agentliste nicht abrufbar")
    targets: list[tuple[str, str]] = []
    offline = 0
    for r in await database.get_winupdates_overview():
        f = flags.get(r["agent_id"])
        if not (r["open"] or (f and f["patches_pending"])):
            continue
        if not f or f["status"] != "online":
            offline += 1
            continue
        targets.append((r["agent_id"], r["hostname"]))
    actor = _wu_actor(admin)
    if targets:
        _spawn_bg(_wu_install_all_bg(targets, actor))
    n = len(targets)
    if n:
        msg = f"Installation auf {n} Rechner{'' if n == 1 else 'n'} gestartet"
        if offline:
            msg += f", {offline} offline ausgelassen"
    else:
        msg = "Kein erreichbarer Rechner mit offenen Updates"
        if offline:
            msg += f" ({offline} offline)"
    return {"ok": True, "agents": n, "offline": offline, "message": msg}

@router.post("/admin/api/packages/{name}/update-all", dependencies=[Depends(_require_admin)])
async def update_all_for_package(name: str, stage: str = "all"):
    """Ein Paket auf jedem Agent upgraden, wo es installiert UND outdated ist.
    Fleet-Update fuer einen einzelnen Paket-Name. Liest aus winget_state /
    choco_state je nach packages.type.

    `stage` filtert nach agents.ring. Staged-Pakete muessen explizit Ring
    setzen statt 'all' — sonst 400."""
    from routes.install import dispatch_install_for_agent

    pkg = await database.get_package(name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht gefunden")
    _check_stage(stage)
    _enforce_staged_guard(pkg, stage)
    allowed_agents = {a["agent_id"] for a in
                      await database.get_agents_by_ring(_stage_to_ring_filter(stage))}

    ptype = pkg.get("type") or "choco"

    affected: list[dict] = []
    if ptype == "winget":
        affected = await database.get_agents_with_winget_package(name)
    elif ptype == "choco":
        affected = await database.get_agents_with_choco_package(name)
    else:
        raise HTTPException(
            status_code=400,
            detail="Update-all fuer custom-Pakete laeuft ueber Push-Update auf der Versions-Seite",
        )

    queued = 0
    for ag in affected:
        if ag["agent_id"] not in allowed_agents:
            continue
        inst = (ag.get("installed_version") or "").strip()
        avail = (ag.get("available_version") or "").strip()
        if not (inst and avail and inst != avail):
            continue  # nicht outdated, skip
        try:
            await dispatch_install_for_agent(ag["agent_id"], ag["hostname"], pkg, triggered_by="bulk:update-all")
            queued += 1
        except HTTPException as e:
            logger.warning("Fleet-update dispatch failed agent=%s: %s",
                           ag["agent_id"], e.detail)

    return {"ok": True, "queued": queued, "agents_outdated": queued}


# ── Audit Log ─────────────────────────────────────────────────────────────────

@router.get("/admin/api/audit", dependencies=[Depends(_require_admin)])
async def get_audit(limit: int = Query(default=200, ge=1, le=1000)):
    return await database.get_audit_log(limit=limit)


# ── Custom File Upload ────────────────────────────────────────────────────────

def _parse_bool_form(value: str, default: bool = True) -> bool:
    if value is None:
        return default
    v = value.strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return default


@router.post("/admin/api/upload", dependencies=[Depends(_require_admin)])
async def upload_custom_file(
    file: UploadFile = File(...),
    display_name: str = Form(""),
    category: str = Form("Custom"),
    install_args: str = Form(""),
    uninstall_cmd: str = Form(""),
    detection_name: str = Form(""),
    target_package: str = Form(""),
    version_label: str = Form(""),
    version_notes: str = Form(""),
    set_current: str = Form("true"),
):
    """
    Upload einer MSI/EXE. Zwei Modi:

    1. **Neues Paket** (`target_package` leer):
       Datei + Metadaten anlegen, automatisch als Version 'v1' registriert
       und sofort aktiv gesetzt.

    2. **Neue Version eines bestehenden Pakets** (`target_package=<name>`):
       Datei wird als zusätzliche Version angelegt. Wenn `set_current=true`
       (Default), wird sie sofort die aktive Version. `version_label` muss
       eindeutig sein (Default: nächste freie 'vN').
    """
    max_mb = await runtime_int("max_upload_mb")
    max_bytes = max_mb * 1024 * 1024

    target_package = (target_package or "").strip()
    is_new_package = not target_package
    existing_pkg: dict | None = None

    if is_new_package:
        display_name = display_name.strip()
        category = category.strip() or "Custom"
        if not display_name or not _TEXT_RE.fullmatch(display_name):
            raise HTTPException(status_code=400, detail="Ungültiger Anzeigename")
        if not _TEXT_RE.fullmatch(category):
            raise HTTPException(status_code=400, detail="Ungültige Kategorie")
    else:
        if not _PKG_NAME_RE.fullmatch(target_package):
            raise HTTPException(status_code=400, detail="Ungültiger target_package")
        existing_pkg = await database.get_package(target_package)
        if not existing_pkg:
            raise HTTPException(
                status_code=404, detail=f"Paket '{target_package}' nicht gefunden"
            )
        if existing_pkg.get("type") != "custom":
            raise HTTPException(
                status_code=400, detail="Nur custom-Pakete unterstützen Versionen"
            )

    final_path, size_bytes, sha256 = await file_uploads.save_upload(file, max_bytes)
    ext = os.path.splitext(file.filename or "")[1].lower()

    msi_meta = {}
    exe_meta = {}
    if ext == ".msi":
        msi_meta = await file_uploads.parse_msi_metadata(final_path)
    elif ext == ".exe":
        exe_meta = await file_uploads.parse_exe_metadata(final_path)

    # Install-Args: Eingabe → Default, im Versions-Modus auch vom Paket erben
    eff_args = _validate_install_args(install_args)
    if not eff_args and not is_new_package:
        eff_args = (existing_pkg.get("install_args") or "").strip()
    if not eff_args:
        eff_args = "/qn /norestart" if ext == ".msi" else "/S"

    # Uninstall-Cmd: Eingabe → vom Paket erben → MSI-Auto
    eff_uninstall = _validate_uninstall_cmd(uninstall_cmd)
    if not eff_uninstall and not is_new_package:
        eff_uninstall = (existing_pkg.get("uninstall_cmd") or "").strip()
    if not eff_uninstall and ext == ".msi" and msi_meta.get("ProductCode"):
        eff_uninstall = file_uploads.build_msi_uninstall_cmd(msi_meta["ProductCode"])

    # Detection-Name: Eingabe → MSI-ProductName → EXE-ProductName (mit
    # CompanyName-Prefix wenn nicht schon enthalten) → vom Paket erben
    eff_detection = detection_name.strip()
    if is_new_package and not eff_detection:
        if msi_meta.get("ProductName"):
            eff_detection = msi_meta["ProductName"]
        elif exe_meta.get("ProductName"):
            pn = exe_meta["ProductName"]
            cn = exe_meta.get("CompanyName", "")
            if cn and cn.lower() not in pn.lower():
                eff_detection = f"{cn} {pn}"
            else:
                eff_detection = pn

    # ── Modus 1: Neues Paket ──
    if is_new_package:
        slug = file_uploads._slug_from_filename(file.filename or "")
        if not _PKG_NAME_RE.fullmatch(slug):
            raise HTTPException(
                status_code=400,
                detail=f"Dateiname ergibt ungültigen Paketnamen: {slug!r}",
            )
        name = await file_uploads._unique_name(slug)

        await database.upsert_custom_package(
            name=name,
            display_name=display_name,
            category=category,
            filename=file.filename or name,
            sha256=sha256,
            size_bytes=size_bytes,
            install_args=eff_args,
            uninstall_cmd=eff_uninstall or None,
            detection_name=eff_detection or None,
        )

        label = _validate_version_label(version_label)
        if not label:
            label = _label_from_msi(msi_meta) or "v1"
        try:
            version_id = await database.add_package_version(
                package_name=name,
                version_label=label,
                filename=file.filename or name,
                sha256=sha256,
                size_bytes=size_bytes,
                install_args=eff_args,
                uninstall_cmd=eff_uninstall or None,
                notes=(version_notes.strip() or None),
            )
        except Exception:
            logger.exception("Version-Insert fehlgeschlagen")
            raise HTTPException(
                status_code=500, detail="Version konnte nicht angelegt werden"
            )

        await database.set_current_package_version(name, version_id)

        return {
            "ok": True,
            "name": name,
            "display_name": display_name,
            "category": category,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "install_args": eff_args,
            "uninstall_cmd": eff_uninstall or None,
            "detection_name": eff_detection or None,
            "msi_metadata": msi_meta,
            "exe_metadata": exe_meta,
            "version": {"id": version_id, "label": label, "is_current": True},
        }

    # ── Modus 2: Neue Version an bestehendes Paket ──
    name = target_package

    existing_labels = await database.get_existing_version_labels(name)
    label = _validate_version_label(version_label)
    if not label:
        msi_label = _label_from_msi(msi_meta)
        if msi_label and msi_label not in existing_labels:
            label = msi_label
        else:
            n = len(existing_labels) + 1
            while f"v{n}" in existing_labels:
                n += 1
            label = f"v{n}"
    if label in existing_labels:
        raise HTTPException(
            status_code=409,
            detail=f"Version-Label '{label}' existiert bereits",
        )

    try:
        version_id = await database.add_package_version(
            package_name=name,
            version_label=label,
            filename=file.filename or name,
            sha256=sha256,
            size_bytes=size_bytes,
            install_args=eff_args,
            uninstall_cmd=eff_uninstall or None,
            notes=(version_notes.strip() or None),
        )
    except Exception:
        logger.exception("Version-Insert fehlgeschlagen (Konflikt)")
        raise HTTPException(
            status_code=409, detail="Version-Label konnte nicht angelegt werden (evtl. doppelt)"
        )

    set_current_flag = _parse_bool_form(set_current, default=True)
    if set_current_flag:
        await database.set_current_package_version(name, version_id)

    return {
        "ok": True,
        "name": name,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "install_args": eff_args,
        "uninstall_cmd": eff_uninstall or None,
        "msi_metadata": msi_meta,
            "exe_metadata": exe_meta,
        "version": {"id": version_id, "label": label, "is_current": set_current_flag},
    }


@router.delete("/admin/api/upload/{name}", dependencies=[Depends(_require_admin)])
async def delete_custom_file(name: str):
    """Alias für DELETE /admin/api/enable/{name} – die unified delete-Logik."""
    return await disable_package(name)


@router.post("/admin/api/upload-plugin", dependencies=[Depends(_require_admin)])
async def upload_plugin_file(
    file: UploadFile = File(...),
    display_name: str = Form(""),
    category: str = Form("Plugins"),
    plugin_host: str = Form(...),
    plugin_folder: str = Form(""),
    target_package: str = Form(""),
):
    """
    Upload einer Plugin-Datei (.dll/.zip/.plgx je nach Host).

    - Neues Paket (`target_package` leer): legt packages-Eintrag mit
      type='plugin' an, slug aus Filename.
    - Bestehendes Paket (`target_package=<name>`): tauscht die Datei
      (Update). Plugin-System hat bewusst keine Versions-Tabelle —
      Updates sind in-place, alte Hash-Files werden bei Bedarf
      bereinigt.
    """
    host = plugin_hosts.get_host(plugin_host)
    if not host:
        raise HTTPException(status_code=400, detail=f"Unbekannter Plugin-Host: {plugin_host}")

    display_name = (display_name or "").strip()
    # Default-Kategorie: Host-Label (z.B. "Notepad++") damit Plugins automatisch
    # unter ihrer Host-App im Kiosk-Grid gruppiert werden. Ueberschreibbar.
    if not (category or "").strip() or (category or "").strip() == "Plugins":
        category = host.label
    else:
        category = (category or "").strip()
    plugin_folder = (plugin_folder or "").strip()

    if not _TEXT_RE.fullmatch(category):
        raise HTTPException(status_code=400, detail="Ungültige Kategorie")

    target_package = (target_package or "").strip()
    is_new_package = not target_package
    existing_pkg: dict | None = None

    if is_new_package:
        if not display_name or not _TEXT_RE.fullmatch(display_name):
            raise HTTPException(status_code=400, detail="Ungültiger Anzeigename")
    else:
        if not _PKG_NAME_RE.fullmatch(target_package):
            raise HTTPException(status_code=400, detail="Ungültiger target_package")
        existing_pkg = await database.get_package(target_package)
        if not existing_pkg:
            raise HTTPException(status_code=404, detail=f"Paket '{target_package}' nicht gefunden")
        if existing_pkg.get("type") != "plugin":
            raise HTTPException(status_code=400, detail="Nur Plugin-Pakete unterstuetzt")

    max_mb = await runtime_int("max_upload_mb")
    max_bytes = max_mb * 1024 * 1024

    final_path, size_bytes, sha256, ext = await file_uploads.save_upload_with_ext(
        file, max_bytes, host.accepted_ext
    )

    # plugin_folder default = filename-stem ohne .dll/.zip/.plgx
    if not plugin_folder:
        stem = os.path.splitext(os.path.basename(file.filename or ""))[0]
        plugin_folder = re.sub(r"[^a-zA-Z0-9._\-+ ]", "", stem).strip() or "Plugin"
    if not _PLUGIN_FOLDER_RE.fullmatch(plugin_folder):
        # Validation failed AFTER upload — ggf. Orphan-File aufraeumen
        # damit der Storage nicht mit ungueltigen Uploads vollaeuft.
        try:
            if await database.sha256_usage_count(sha256) == 0:
                file_uploads.delete_file(sha256)
        except Exception:
            pass
        raise HTTPException(
            status_code=400,
            detail="plugin_folder darf nur a-z, 0-9, . _ - + Leerzeichen enthalten (max 80)",
        )

    if is_new_package:
        slug = file_uploads._slug_from_filename(file.filename or "")
        if not _PKG_NAME_RE.fullmatch(slug):
            raise HTTPException(
                status_code=400,
                detail=f"Dateiname ergibt ungültigen Paketnamen: {slug!r}",
            )
        name = await file_uploads._unique_name(slug)
        await database.upsert_plugin_package(
            name=name,
            display_name=display_name,
            category=category,
            plugin_host=host.id,
            plugin_folder=plugin_folder,
            filename=file.filename or name,
            sha256=sha256,
            size_bytes=size_bytes,
        )
        return {
            "ok": True,
            "name": name,
            "display_name": display_name,
            "category": category,
            "plugin_host": host.id,
            "plugin_folder": plugin_folder,
            "filename": file.filename,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "ext": ext,
        }

    # update existing plugin
    name = target_package
    old_sha = existing_pkg.get("sha256") or ""
    await database.upsert_plugin_package(
        name=name,
        display_name=display_name or existing_pkg.get("display_name") or name,
        category=category,
        plugin_host=host.id,
        plugin_folder=plugin_folder,
        filename=file.filename or name,
        sha256=sha256,
        size_bytes=size_bytes,
    )
    # Alten Hash bereinigen wenn niemand sonst ihn nutzt
    if old_sha and old_sha != sha256:
        if await database.sha256_usage_count(old_sha) == 0:
            file_uploads.delete_file(old_sha)
    return {
        "ok": True,
        "name": name,
        "plugin_host": host.id,
        "plugin_folder": plugin_folder,
        "filename": file.filename,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "ext": ext,
    }


_EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def _ext_data_dir(ext_id: str) -> str:
    return os.path.join(os.path.dirname(database.DB_PATH), "ext", ext_id)


def _parse_managed_schema(zip_bytes: bytes) -> dict:
    """Liest managed_schema.json (properties) aus dem Extension-ZIP. {} wenn keins."""
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
            if "managed_schema.json" not in z.namelist():
                return {}
            schema = json.loads(z.read("managed_schema.json").decode("utf-8"))
        return schema.get("properties", {}) or {}
    except Exception:
        return {}


def _sanitize_managed_cfg(raw_cfg: dict, props: dict) -> dict:
    """Nur Keys aus dem Schema, Werte auf str/bool/int beschraenkt."""
    out = {}
    for k, v in (raw_cfg or {}).items():
        if k not in props:
            continue
        if isinstance(v, bool) or isinstance(v, int):
            out[k] = v
        elif isinstance(v, str):
            out[k] = v[:2000]
        # alles andere (dict/list/None) verworfen
    return out


def _ver_tuple(v: str):
    """Lockerer Versionsvergleich fuer Extension-Versionen (manifest 'version')."""
    parts = []
    for p in str(v or "").split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    return tuple(parts)


@router.post("/admin/api/upload-extension", dependencies=[Depends(_require_admin)])
async def upload_extension_file(
    file: UploadFile = File(...),
    display_name: str = Form(""),
    category: str = Form("Browser-Extensions"),
    target_package: str = Form(""),
    managed_cfg: str = Form("{}"),
):
    """Upload einer Browser-Extension (ZIP, MV3). Softshelf packt+signiert eine
    CRX3, leitet die Extension-ID ab und hostet update.xml + app.crx.

    Neues Paket: neuer RSA-Key wird generiert (ID stabil ueber Re-Uploads).
    Re-Upload (target_package): bestehender Key wird wiederverwendet, die
    Version MUSS steigen (sonst kein Browser-Auto-Update)."""
    import crx as _crx

    max_mb = await runtime_int("max_upload_mb")
    data = await file.read()
    if len(data) > max_mb * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"ZIP groesser als {max_mb} MB")
    if len(data) < 100:
        raise HTTPException(status_code=400, detail="ZIP leer/zu klein")

    # ZIP + manifest validieren
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            bad = z.testzip()
            if bad is not None:
                raise HTTPException(status_code=400, detail=f"ZIP defekt: {bad}")
            names = z.namelist()
            if "manifest.json" not in names:
                raise HTTPException(status_code=400, detail="Keine manifest.json im ZIP-Wurzelverzeichnis")
            manifest = json.loads(z.read("manifest.json").decode("utf-8"))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Kein gueltiges Extension-ZIP: {e}")

    if manifest.get("manifest_version") != 3:
        raise HTTPException(status_code=400, detail="Nur Manifest V3 unterstuetzt")
    ext_version = str(manifest.get("version") or "").strip()
    if not re.fullmatch(r"\d+(\.\d+){0,3}", ext_version):
        raise HTTPException(status_code=400, detail=f"Ungueltige manifest-Version: {ext_version!r}")
    mf_name = (manifest.get("name") or "").strip()

    category = (category or "Browser-Extensions").strip()
    if not _TEXT_RE.fullmatch(category):
        raise HTTPException(status_code=400, detail="Ungueltige Kategorie")

    props = _parse_managed_schema(data)
    try:
        cfg = _sanitize_managed_cfg(json.loads(managed_cfg or "{}"), props)
    except Exception:
        raise HTTPException(status_code=400, detail="managed_cfg ist kein gueltiges JSON")

    # Key bestimmen: Re-Upload -> bestehenden Key wiederverwenden
    target_package = (target_package or "").strip()
    if target_package:
        if not _PKG_NAME_RE.fullmatch(target_package):
            raise HTTPException(status_code=400, detail="Ungueltiger target_package")
        existing = await database.get_package(target_package)
        if not existing or existing.get("type") != "extension":
            raise HTTPException(status_code=404, detail="Extension-Paket nicht gefunden")
        if _ver_tuple(ext_version) <= _ver_tuple(existing.get("ext_version") or "0"):
            raise HTTPException(
                status_code=400,
                detail=f"Version muss steigen (vorhanden: {existing.get('ext_version')}, neu: {ext_version})",
            )
        pem = await database.get_extension_private_key(target_package)
        if not pem:
            raise HTTPException(status_code=500, detail="Kein Signing-Key fuer dieses Paket gefunden")
        name = target_package
        display_name = (display_name or existing.get("display_name") or name).strip()
    else:
        pem = _crx.generate_private_key_pem()
        display_name = (display_name or mf_name or "").strip()
        if not display_name or not _TEXT_RE.fullmatch(display_name):
            raise HTTPException(status_code=400, detail="Ungueltiger Anzeigename")
        slug = file_uploads._slug_from_filename(file.filename or (mf_name + ".zip"))
        if not _PKG_NAME_RE.fullmatch(slug):
            raise HTTPException(status_code=400, detail=f"Dateiname ergibt ungueltigen Paketnamen: {slug!r}")
        name = await file_uploads._unique_name(slug)

    # ext_id + CRX bauen
    ext_id = _crx.extension_id_from_pem(pem)
    if not _EXT_ID_RE.fullmatch(ext_id):
        raise HTTPException(status_code=500, detail="Abgeleitete ext_id ungueltig")
    try:
        crx_bytes = _crx.pack_crx(data, pem)
    except Exception as e:
        logger.exception("CRX packen fehlgeschlagen")
        raise HTTPException(status_code=500, detail=f"CRX-Packen fehlgeschlagen: {e}")

    # Artefakte ablegen: data/ext/<ext_id>/{app.crx, source.zip}
    import hashlib as _hl
    sha256 = _hl.sha256(data).hexdigest()
    d = _ext_data_dir(ext_id)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "app.crx"), "wb") as f:
        f.write(crx_bytes)
    with open(os.path.join(d, "source.zip"), "wb") as f:
        f.write(data)

    await database.upsert_extension_package(
        name=name, display_name=display_name, category=category,
        ext_id=ext_id, ext_version=ext_version, ext_private_key=pem,
        ext_managed_cfg=json.dumps(cfg),
        filename=file.filename or (name + ".zip"), sha256=sha256, size_bytes=len(data),
    )

    proxy_url = (await runtime_value("proxy_public_url") or "").rstrip("/")
    return {
        "ok": True, "name": name, "display_name": display_name, "category": category,
        "ext_id": ext_id, "ext_version": ext_version,
        "managed_schema": props, "managed_cfg": cfg,
        "update_url": f"{proxy_url}/ext/{ext_id}/update.xml" if proxy_url else f"/ext/{ext_id}/update.xml",
        "crx_bytes": len(crx_bytes),
    }


@router.patch("/admin/api/packages/{name}/ext-config", dependencies=[Depends(_require_admin)])
async def update_extension_config(name: str, request: Request):
    """Managed-Config (z.B. start_url) aktualisieren — kein Repack noetig,
    der Wert landet nur in der Policy-Registry beim naechsten Deploy."""
    if not _PKG_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungueltiger Paketname")
    pkg = await database.get_package(name)
    if not pkg or pkg.get("type") != "extension":
        raise HTTPException(status_code=404, detail="Extension-Paket nicht gefunden")
    body = await request.json()
    raw = body.get("managed_cfg") if isinstance(body, dict) else None
    if not isinstance(raw, dict):
        raise HTTPException(status_code=400, detail="managed_cfg (dict) erwartet")
    d = _ext_data_dir(pkg["ext_id"])
    props = {}
    src_zip = os.path.join(d, "source.zip")
    if os.path.isfile(src_zip):
        with open(src_zip, "rb") as f:
            props = _parse_managed_schema(f.read())
    cfg = _sanitize_managed_cfg(raw, props)
    async with database._db() as db:
        await db.execute(
            "UPDATE packages SET ext_managed_cfg = ?, updated_at = datetime('now') WHERE name = ?",
            (json.dumps(cfg), name),
        )
        await db.commit()
    return {"ok": True, "managed_cfg": cfg}


@router.post("/admin/api/upload-folder", dependencies=[Depends(_require_admin)])
async def upload_custom_folder(
    files: list[UploadFile] = File(...),
    display_name: str = Form(""),
    category: str = Form("Custom"),
    install_args: str = Form(""),
    uninstall_cmd: str = Form(""),
    detection_name: str = Form(""),
    entry_point: str = Form(""),
    target_package: str = Form(""),
    version_label: str = Form(""),
    version_notes: str = Form(""),
    set_current: str = Form("true"),
):
    """
    Upload eines Programm-Ordners. Der Browser sendet alle Dateien des Ordners
    via webkitdirectory; der Server zippt sie zu einem einzelnen Archiv und
    legt es im selben File-Storage ab wie die Single-File-Uploads.

    Zwei Modi (analog zu /admin/api/upload):
    1. **Neues Paket** (target_package leer)
    2. **Neue Version** an bestehendes Paket (target_package gesetzt)
    """
    import json as _json

    max_mb = await runtime_int("max_upload_mb")
    max_bytes = max_mb * 1024 * 1024

    target_package = (target_package or "").strip()
    is_new_package = not target_package
    existing_pkg: dict | None = None

    if is_new_package:
        display_name = display_name.strip()
        category = category.strip() or "Custom"
        if not display_name or not _TEXT_RE.fullmatch(display_name):
            raise HTTPException(status_code=400, detail="Ungültiger Anzeigename")
        if not _TEXT_RE.fullmatch(category):
            raise HTTPException(status_code=400, detail="Ungültige Kategorie")
    else:
        if not _PKG_NAME_RE.fullmatch(target_package):
            raise HTTPException(status_code=400, detail="Ungültiger target_package")
        existing_pkg = await database.get_package(target_package)
        if not existing_pkg:
            raise HTTPException(
                status_code=404, detail=f"Paket '{target_package}' nicht gefunden"
            )
        if existing_pkg.get("type") != "custom":
            raise HTTPException(
                status_code=400, detail="Nur custom-Pakete unterstützen Versionen"
            )

    folder_path, total_size, sha256, entries = await file_uploads.save_folder_upload(
        files, max_bytes
    )

    # Background-ZIP erstellen (Agent laedt spaeter {sha256}.zip)
    asyncio.get_event_loop().run_in_executor(
        None, file_uploads.zip_folder_background, sha256
    )

    # Entry-Point validieren / ermitteln
    eff_entry = _validate_entry_point(entry_point or "")
    if eff_entry and eff_entry not in entries:
        raise HTTPException(
            status_code=400,
            detail=f"Entry-Point '{eff_entry}' ist nicht in den hochgeladenen Dateien enthalten",
        )
    if not eff_entry:
        eff_entry = file_uploads.pick_default_entry(entries)
        if not eff_entry:
            raise HTTPException(
                status_code=400,
                detail="Konnte keinen Entry-Point ermitteln — bitte manuell angeben",
            )

    # Installer-Metadata direkt vom Entry-Point File (kein 7z auf ZIP noetig)
    entry_abs = os.path.join(folder_path, eff_entry.replace("/", os.sep))
    meta = {}
    if os.path.isfile(entry_abs):
        meta = await file_uploads.parse_exe_metadata(entry_abs)

    # Defaults für Args
    eff_args = _validate_install_args(install_args)
    if not eff_args and not is_new_package:
        eff_args = (existing_pkg.get("install_args") or "").strip()
    # Falls Metadata Install-Args liefert (z.B. NSIS /S), als Default nehmen
    if not eff_args and meta.get("install_args"):
        eff_args = meta["install_args"]

    # Uninstall-Cmd
    eff_uninstall = _validate_uninstall_cmd(uninstall_cmd)
    if not eff_uninstall and not is_new_package:
        eff_uninstall = (existing_pkg.get("uninstall_cmd") or "").strip()

    eff_detection = detection_name.strip()
    # Detection-Name aus Metadata prefillen wenn nicht gesetzt
    if not eff_detection and meta.get("ProductName"):
        company = meta.get("CompanyName") or ""
        product = meta["ProductName"]
        if company and company.lower() not in product.lower():
            eff_detection = f"{company} {product}"
        else:
            eff_detection = product

    archive_filename = f"{sha256}.zip"  # ZIP wird im Background erstellt
    entries_json = _json.dumps(entries)

    # ── Modus 1: Neues Paket ──
    if is_new_package:
        # Slug aus dem display_name (nicht aus filename, da das nur "<sha>.zip" wäre)
        slug_base = re.sub(r"[^a-zA-Z0-9._\-]", "_", display_name)
        slug_base = re.sub(r"_+", "_", slug_base).strip("_-.")
        if not slug_base:
            slug_base = "paket"
        if not slug_base[0].isalnum():
            slug_base = "p_" + slug_base
        slug = slug_base[:100]
        if not _PKG_NAME_RE.fullmatch(slug):
            raise HTTPException(
                status_code=400,
                detail=f"Display-Name ergibt ungültigen Paketnamen: {slug!r}",
            )
        name = await file_uploads._unique_name(slug)

        await database.upsert_custom_package(
            name=name,
            display_name=display_name,
            category=category,
            filename=archive_filename,
            sha256=sha256,
            size_bytes=total_size,
            install_args=eff_args,
            uninstall_cmd=eff_uninstall or None,
            detection_name=eff_detection or None,
            archive_type="archive",
            entry_point=eff_entry,
        )

        label = _validate_version_label(version_label) or "v1"
        try:
            version_id = await database.add_package_version(
                package_name=name,
                version_label=label,
                filename=archive_filename,
                sha256=sha256,
                size_bytes=total_size,
                install_args=eff_args,
                uninstall_cmd=eff_uninstall or None,
                notes=(version_notes.strip() or None),
                archive_type="archive",
                entry_point=eff_entry,
                archive_entries=entries_json,
            )
        except Exception:
            logger.exception("Version-Insert fehlgeschlagen")
            raise HTTPException(
                status_code=500, detail="Version konnte nicht angelegt werden"
            )
        await database.set_current_package_version(name, version_id)

        return {
            "ok":             True,
            "name":           name,
            "display_name":   display_name,
            "category":       category,
            "size_bytes":     total_size,
            "sha256":         sha256,
            "archive_type":   "archive",
            "entry_point":    eff_entry,
            "entries":        entries,
            "install_args":   eff_args,
            "uninstall_cmd":  eff_uninstall or None,
            "detection_name": eff_detection or None,
            "version":        {"id": version_id, "label": label, "is_current": True},
        }

    # ── Modus 2: Neue Version an bestehendes Paket ──
    name = target_package
    existing_labels = await database.get_existing_version_labels(name)
    label = _validate_version_label(version_label)
    if not label:
        n = len(existing_labels) + 1
        while f"v{n}" in existing_labels:
            n += 1
        label = f"v{n}"
    if label in existing_labels:
        raise HTTPException(
            status_code=409, detail=f"Version-Label '{label}' existiert bereits",
        )

    try:
        version_id = await database.add_package_version(
            package_name=name,
            version_label=label,
            filename=archive_filename,
            sha256=sha256,
            size_bytes=total_size,
            install_args=eff_args,
            uninstall_cmd=eff_uninstall or None,
            notes=(version_notes.strip() or None),
            archive_type="archive",
            entry_point=eff_entry,
            archive_entries=entries_json,
        )
    except Exception:
        logger.exception("Version-Insert fehlgeschlagen (Konflikt)")
        raise HTTPException(
            status_code=409, detail="Version-Label konnte nicht angelegt werden (evtl. doppelt)"
        )

    set_current_flag = _parse_bool_form(set_current, default=True)
    if set_current_flag:
        await database.set_current_package_version(name, version_id)

    return {
        "ok":           True,
        "name":         name,
        "size_bytes":   total_size,
        "sha256":       sha256,
        "archive_type": "archive",
        "entry_point":  eff_entry,
        "entries":      entries,
        "version":      {"id": version_id, "label": label, "is_current": set_current_flag},
    }


@router.get("/admin/api/storage", dependencies=[Depends(_require_admin)])
async def get_storage():
    """Freier/genutzter Speicherplatz auf der Upload-Partition."""
    return file_uploads.get_storage_info()


# ── Runtime Settings ──────────────────────────────────────────────────────────

_SECRET_MASK = "••••••••"


class SettingsUpdate(BaseModel):
    """Partial update. Nur Keys die gesendet werden, werden verändert."""
    values: dict[str, str]


@router.get("/admin/api/settings", dependencies=[Depends(_require_admin)])
async def get_settings_view():
    """
    Gibt alle Runtime-Settings zurück. Secrets werden maskiert,
    aber `has_value` zeigt an ob ein Wert gesetzt ist.
    """
    current = await database.get_all_settings()
    result = []
    for key, meta in RUNTIME_KEYS.items():
        raw = current.get(key, "") or meta.get("default", "")
        has_value = bool(current.get(key) or (not meta.get("required")))
        if meta.get("secret"):
            value = _SECRET_MASK if current.get(key) else ""
        else:
            value = raw
        result.append({
            "key": key,
            "label": meta["label"],
            "help": meta.get("help", ""),
            "type": meta.get("type", "string"),
            "secret": meta.get("secret", False),
            "required": meta.get("required", False),
            "value": value,
            "has_value": has_value,
            "default": meta.get("default", ""),
        })
    return {"settings": result}


@router.patch("/admin/api/settings", dependencies=[Depends(_require_admin)])
async def patch_settings(body: SettingsUpdate):
    """
    Partial Update. Wenn ein Secret-Wert gleich dem Maskierungs-Platzhalter ist,
    wird er ignoriert (unverändert gelassen).
    """
    to_apply: dict[str, str] = {}
    errors: dict[str, str] = {}

    for key, value in body.values.items():
        if key not in RUNTIME_KEYS:
            errors[key] = "Unbekannter Key"
            continue
        # Maskierungs-Platzhalter → überspringen (bedeutet "nicht geändert")
        if RUNTIME_KEYS[key].get("secret") and value == _SECRET_MASK:
            continue
        try:
            to_apply[key] = validate_runtime_value(key, value)
        except ValueError as e:
            errors[key] = str(e)

    if errors:
        raise HTTPException(status_code=400, detail={"errors": errors})

    if to_apply:
        await database.set_settings_bulk(to_apply)

    return {"ok": True, "updated": list(to_apply.keys())}


@router.post("/admin/api/settings/rotate-registration-secret",
             dependencies=[Depends(_require_admin)])
async def rotate_registration_secret():
    """Generiert ein neues Registration-Secret und speichert es."""
    new_secret = secrets.token_hex(32)
    await database.set_setting("registration_secret", new_secret)
    return {"ok": True, "new_secret": new_secret}


@router.get("/admin/api/settings/{key}/reveal")
async def reveal_setting(key: str, request: Request, user: dict = Depends(_require_admin)):
    """
    Gibt den echten Wert eines Secret-Settings zurueck (fuer den Anzeigen-Button
    im Admin-UI). Non-secrets werden über den normalen GET /settings geliefert.
    Nur Admin-Browser-Session — kein viewer, kein API-Token (auch kein full-scope).
    """
    if not _is_admin_browser_session(request, user):
        raise HTTPException(
            status_code=403,
            detail="Secrets sind nur fuer Admins per Browser-Session sichtbar.",
        )
    if key not in RUNTIME_KEYS:
        raise HTTPException(status_code=404, detail="Unbekannter Key")
    meta = RUNTIME_KEYS[key]
    if not meta.get("secret"):
        raise HTTPException(status_code=400, detail="Nur für Secret-Werte")
    value = await database.get_setting(key, "")
    return {"key": key, "value": value}


# ── Branding (App-Icon fuer Apps & Features) ──────────────────────────────────

def _branding_dir() -> str:
    return os.path.join(os.path.dirname(database.DB_PATH), "branding")


def _branding_icon_path() -> str:
    return os.path.join(_branding_dir(), "icon.ico")


_ALLOWED_ICON_EXTS = (".ico", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")
_MAX_ICON_BYTES = 5 * 1024 * 1024  # 5 MB
# Pixel-Limit gegen Decompression-Bombs: 1024x1024 RGBA = ~4 MB RAM, das reicht
# fuer Apps & Features (max sinnvolle Groesse ist 256x256, wir lassen 2x Buffer).
_MAX_ICON_PIXELS = 2 * 1024 * 1024
_ICON_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def _convert_to_ico(raw: bytes) -> bytes:
    """Liest ein beliebiges Bildformat und gibt ein Multi-Resolution ICO zurueck.

    Hardening:
      - Pixel-Limit (~2 Mpx) gegen Decompression-Bomb-DoS
      - DecompressionBombError wird explizit gefangen
      - img.load() forciert vollstaendigen Decode bevor convert() Speicher allokiert
    """
    try:
        img = Image.open(io.BytesIO(raw))
    except UnidentifiedImageError:
        raise HTTPException(status_code=400, detail="Datei ist kein gueltiges Bild")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Bild konnte nicht gelesen werden: {e}")

    if img.size[0] * img.size[1] > _MAX_ICON_PIXELS:
        raise HTTPException(
            status_code=400,
            detail=f"Bild zu gross ({img.size[0]}x{img.size[1]}, max ~2 Megapixel)",
        )
    if img.size[0] < 16 or img.size[1] < 16:
        raise HTTPException(
            status_code=400,
            detail="Bild zu klein (min 16x16 Pixel)",
        )

    try:
        img.load()
    except DecompressionBombError:
        raise HTTPException(status_code=400, detail="Bild als Dekompressionsbombe erkannt")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Bild-Decode fehlgeschlagen: {e}")

    img = img.convert("RGBA")

    # Nur die Groessen behalten die in das Original passen (kein Hochskalieren —
    # Pillow upsampled sonst aliased).
    max_dim = max(img.size)
    sizes = [s for s in _ICON_SIZES if s[0] <= max_dim]

    out = io.BytesIO()
    img.save(out, format="ICO", sizes=sizes)
    return out.getvalue()


def _icon_status() -> dict:
    path = _branding_icon_path()
    if not os.path.isfile(path):
        return {"exists": False, "uploaded_at": None, "size": None}
    stat = os.stat(path)
    return {
        "exists": True,
        "uploaded_at": int(stat.st_mtime),
        "size": stat.st_size,
    }


@router.get("/admin/api/branding", dependencies=[Depends(_require_admin)])
async def get_branding():
    """Status des Branding-Icons (existiert ja/nein, mtime fuer Cache-Busting)."""
    return {"icon": _icon_status()}


@router.post("/admin/api/branding/icon", dependencies=[Depends(_require_admin)])
async def upload_branding_icon(file: UploadFile = File(...)):
    """Nimmt ein Icon (ICO/PNG/JPG/...) entgegen und speichert es als Multi-Res ICO."""
    ext = os.path.splitext(file.filename or "")[1].lower()
    if ext not in _ALLOWED_ICON_EXTS:
        raise HTTPException(
            status_code=400,
            detail=f"Dateityp nicht erlaubt. Erlaubt: {', '.join(_ALLOWED_ICON_EXTS)}",
        )

    raw = await file.read(_MAX_ICON_BYTES + 1)
    if len(raw) > _MAX_ICON_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Datei zu gross (max {_MAX_ICON_BYTES // 1024 // 1024} MB)",
        )
    if not raw:
        raise HTTPException(status_code=400, detail="Datei ist leer")

    ico_bytes = _convert_to_ico(raw)

    os.makedirs(_branding_dir(), exist_ok=True)
    icon_path = _branding_icon_path()
    tmp_path = icon_path + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(ico_bytes)
    os.replace(tmp_path, icon_path)

    return {"ok": True, "icon": _icon_status()}


@router.delete("/admin/api/branding/icon", dependencies=[Depends(_require_admin)])
async def delete_branding_icon():
    """Entfernt das hochgeladene Icon (PyInstaller faellt dann auf Default zurueck)."""
    try:
        os.unlink(_branding_icon_path())
    except FileNotFoundError:
        pass
    return {"ok": True, "icon": _icon_status()}


@router.get("/admin/api/branding/icon", dependencies=[Depends(_require_admin)])
async def get_branding_icon():
    """Liefert das gespeicherte Icon zur Vorschau im Admin-UI."""
    path = _branding_icon_path()
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Kein Icon hochgeladen")
    with open(path, "rb") as f:
        data = f.read()
    return Response(content=data, media_type="image/x-icon")


def _read_icon_b64() -> str | None:
    """Liest das Icon vom Disk und gibt es base64-encoded zurueck (oder None)."""
    path = _branding_icon_path()
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode("ascii")


# ── Client Build (Wine PyInstaller builder) ───────────────────────────────────

@router.get("/admin/api/build/status", dependencies=[Depends(_require_admin)])
async def build_status():
    """Gibt den Status des letzten Build + eine Liste der letzten 10 Builds zurück."""
    latest = await database.get_latest_successful_build()
    recent = await database.get_builds(limit=10)

    slug = await runtime_value("product_slug") or "Softshelf"
    tray_name  = f"{slug}.exe"
    setup_name = f"{slug}-setup.exe"

    downloads_dir = "/app/downloads"
    tray_path  = os.path.join(downloads_dir, tray_name)
    setup_path = os.path.join(downloads_dir, setup_name)

    def _info(path: str) -> dict | None:
        if os.path.isfile(path):
            stat = os.stat(path)
            return {"size": stat.st_size, "mtime": int(stat.st_mtime)}
        return None

    return {
        "latest_build": latest,
        "recent_builds": recent,
        "slug": slug,
        "tray_name": tray_name,
        "setup_name": setup_name,
        "artifacts": {
            tray_name:  _info(tray_path),
            setup_name: _info(setup_path),
        },
    }


class BuildTriggerBody(BaseModel):
    version_override: str = Field(default="", max_length=50)


def _read_tray_version() -> str:
    """Liest TRAY_VERSION aus /app/_tray_version.py (vom Dockerfile rein
    kopiert). Fallback wenn Datei fehlt — sollte im Production-Image nicht
    passieren, aber kein Boot-Crash bei Migrationen."""
    try:
        from _tray_version import TRAY_VERSION  # type: ignore
        return str(TRAY_VERSION)
    except Exception:
        return "0.0.0-unknown"


# WICHTIG: /build/versions MUSS vor /build/{build_id} registriert sein,
# sonst matcht FastAPI 'versions' als build_id-Path-Param.
@router.get("/admin/api/build/versions", dependencies=[Depends(_require_admin)])
async def build_versions():
    """Liefert alle drei Versions-Eintraege fuer die Settings-Page:
    Backend (proxy code), Tray-Soll (committed), Tray-Gebaut (last successful build).
    """
    from main import VERSION as _backend_version  # type: ignore
    tray_soll = _read_tray_version()
    current_build = await database.get_current_build()
    return {
        "backend": _backend_version,
        "tray_soll": tray_soll,
        "tray_built": (current_build or {}).get("version"),
        "tray_built_at": (current_build or {}).get("finished_at"),
        "needs_rebuild": bool(
            current_build and current_build.get("version") != tray_soll
        ),
    }


@router.get("/admin/api/build/{build_id}", dependencies=[Depends(_require_admin)])
async def build_detail(build_id: int):
    build = await database.get_build(build_id)
    if not build:
        raise HTTPException(status_code=404, detail="Build nicht gefunden")
    return build


@router.post("/admin/api/build", dependencies=[Depends(_require_admin)])
async def trigger_build(body: BuildTriggerBody | None = None):
    """
    Triggert einen neuen EXE-Build via den builder-Container.
    Benötigt dass proxy_public_url in den Einstellungen gesetzt ist.

    Body (optional):
      version_override: str  — wenn gesetzt, ueberschreibt den
        TRAY_VERSION-Default fuer diesen einen Build (z.B. "2.4.0-rc1").
        Wird gegen die Version-Regex validiert.
    """
    proxy_url = await runtime_value("proxy_public_url")
    if not proxy_url:
        raise HTTPException(
            status_code=400,
            detail="proxy_public_url ist nicht gesetzt. Bitte zuerst in den Einstellungen eintragen.",
        )

    # Slug aus Runtime-Settings. Der Validator beim Speichern stellt sicher,
    # dass hier nur ein legitimer Wert stehen kann — zusaetzlich validiert
    # der Builder und build.sh das nochmal vor der Verwendung (defense in depth).
    slug        = await runtime_value("product_slug") or "Softshelf"
    publisher   = await runtime_value("publisher") or slug
    app_name    = await runtime_value("client_app_name") or slug
    icon_b64    = _read_icon_b64()  # None wenn kein Icon hochgeladen

    cfg = get_settings()
    # Tray-Version-Source-of-Truth: client/_tray_version.py.
    version = _read_tray_version()

    # Optional Override (z.B. Release-Candidate ohne Code-Bump)
    if body and body.version_override:
        ov = body.version_override.strip()
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._\-+]{0,49}", ov):
            raise HTTPException(
                status_code=400,
                detail="version_override darf nur a-z, 0-9, Punkt, Strich, Plus enthalten",
            )
        version = ov

    build_id = await database.start_build_log(proxy_url, version)

    # Build im Hintergrund starten, nicht auf Ergebnis warten
    _spawn_bg(_run_build_async(
        build_id, cfg.builder_url, proxy_url, version, slug, publisher,
        app_name, icon_b64,
    ))

    return {"ok": True, "build_id": build_id, "status": "running"}


async def _compute_sha256(path: str) -> str | None:
    """sha256 einer Datei. Async via to_thread um nicht zu blocken."""
    import hashlib
    try:
        def _calc():
            h = hashlib.sha256()
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()
        return await asyncio.to_thread(_calc)
    except Exception:
        return None


async def _run_build_async(
    build_id: int,
    builder_url: str,
    proxy_url: str,
    version: str,
    slug: str,
    publisher: str,
    app_name: str,
    icon_b64: str | None,
):
    """Ruft den Builder-Container auf und speichert das Ergebnis im build_log.

    Bei Erfolg werden die sha256-Hashes der gebauten EXEs (Setup + Tray)
    berechnet und persistiert — Source-of-Truth fuer Tray-Self-Update.
    `database.finish_build_log` markiert den erfolgreichen Build automatisch
    als is_current (alte Builds entmarken).
    """
    status = "failed"
    log = ""
    setup_sha: str | None = None
    tray_sha: str | None = None
    try:
        async with httpx.AsyncClient(timeout=600) as c:
            payload = {
                "proxy_url": proxy_url,
                "version": version,
                "product_slug": slug,
                "publisher": publisher,
                "client_app_name": app_name,
            }
            if icon_b64:
                payload["icon_ico_b64"] = icon_b64
            # Shared-Secret-Auth zum Builder (BUILD_SHARED_SECRET bzw.
            # SECRET_KEY, der Builder bekommt denselben Wert via Compose-Env).
            from config import build_auth_token
            _auth = build_auth_token()
            r = await c.post(
                f"{builder_url}/build", json=payload,
                headers={"X-Build-Auth": _auth},
            )
            data = r.json()
            log = data.get("log", "")
            status = "success" if data.get("ok") else "failed"
    except Exception as e:
        log = f"Builder nicht erreichbar: {e}"
        status = "failed"
    finally:
        # Bei Erfolg sha256 der gebauten EXEs berechnen
        if status == "success":
            downloads_dir = "/app/downloads"
            setup_path = os.path.join(downloads_dir, f"{slug}-setup.exe")
            tray_path = os.path.join(downloads_dir, f"{slug}.exe")
            if os.path.isfile(setup_path):
                setup_sha = await _compute_sha256(setup_path)
            if os.path.isfile(tray_path):
                tray_sha = await _compute_sha256(tray_path)
        await database.finish_build_log(
            build_id, status, log,
            setup_sha=setup_sha, tray_sha=tray_sha,
        )


# ── Agent-Management (v2.4 Modul) ─────────────────────────────────────────────
#
# Tray-App-Lifecycle: Version-Tracking + Push-Update + Self-Update-Source.
# Komplementaer zu Tactical (Online-Status, OS-Inventur) — wir tracken das
# was Tactical NICHT weiss: welche Softshelf-Tray-Version laeuft auf dem
# Geraet, ist sie aktuell, und wenn nicht: zentral pushen.

@router.get("/admin/api/clients/version-distribution",
            dependencies=[Depends(_require_admin)])
async def clients_version_distribution():
    """Aggregiert Tray-Client-Versions ueber alle Agents.

    Wird vom Banner im Clients-Tab gelesen ("12 von 35 outdated") und
    fuer den Filter 'outdated_only'."""
    return await database.get_client_version_distribution()


async def _check_client_update_prereqs() -> tuple[dict, str, str, str, str]:
    """Validiert Runtime-Settings + Build VOR Erstellung eines action_log.
    Wirft HTTPException bei Konfigurationsfehlern.
    Returns (current_build, proxy_url, reg_secret, slug, target_version)."""
    current = await database.get_current_build()
    if not current or current.get("status") != "success":
        raise HTTPException(
            status_code=400,
            detail="Kein aktueller Build vorhanden — bitte zuerst EXEs bauen.",
        )
    proxy_url_raw = await runtime_value("proxy_public_url")
    if not proxy_url_raw:
        raise HTTPException(
            status_code=400,
            detail="proxy_public_url nicht gesetzt — Setup-Download ginge nicht.",
        )
    proxy_url = proxy_url_raw.rstrip("/")
    reg_secret = await runtime_value("registration_secret") or ""
    slug = await runtime_value("product_slug") or "Softshelf"
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,30}", slug):
        raise HTTPException(status_code=500, detail="Ungueltiger product_slug in Settings")
    target_version = current.get("version") or "?"
    return (current, proxy_url, reg_secret, slug, target_version)


async def _do_client_update(
    agent_id: str, agent: dict, existing_log_id: int | None = None,
    triggered_by: str | None = None,
) -> dict:
    """Eigentliches Client-Update: Setup.exe laden und als SYSTEM ausfuehren.
    Laeuft wie alle Paket-Aktionen ueber Bootstrap + Callback (fire-and-
    forget): das Script holt sich der Agent per HTTP, das Ergebnis kommt
    ueber /api/v1/callback. Damit steht das Registrierungs-Secret nicht mehr
    in der Tactical-Befehlshistorie, und ein Massen-Update wartet nicht
    Agent fuer Agent auf den Setup-Lauf.

    Normalfall: Aufruf aus der Warteschlange (client-Lane) mit
    existing_log_id. Prerequisites werden VOR dem action_log geprueft, damit
    ein Settings-Fehler keinen haengenden Eintrag hinterlaesst.
    """
    from routes.install import _build_script_and_bootstrap, _deliver_command_bg, _ps_quote

    current, proxy_url, reg_secret, slug, target_version = await _check_client_update_prereqs()

    job_id = _make_random_token()
    meta = json.dumps({"target_version": target_version})
    package_name = f"client-update:{target_version}"
    display_name = f"Tray-Update auf {target_version}"
    if existing_log_id:
        await database.repurpose_queued_action_log(
            existing_log_id, job_id=job_id, metadata=meta,
        )
        log_id = existing_log_id
    else:
        log_id = await database.create_action_log(
            agent_id, agent.get("hostname") or "",
            package_name, display_name,
            "client_update", "install",
            job_id=job_id, metadata=meta,
            triggered_by=triggered_by,
        )

    nonce = __import__("secrets").token_hex(4)
    setup_url = f"{proxy_url}/download/{slug}-setup.exe"
    # Soll-Pruefsumme des Setups aus dem Build: das Setup laeuft als SYSTEM,
    # ohne Vergleich koennte es auf dem Weg (http://) ausgetauscht werden.
    setup_sha = str(current.get("setup_sha") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", setup_sha):
        setup_sha = ""
    # $args ist in PowerShell eine automatische Variable → $sargs.
    # $env:TEMP ist unter SYSTEM der geschuetzte Auftragsordner (siehe
    # routes.install._PS_SECURE_WORKDIR): Setup.exe darf nicht direkt aus
    # C:\Windows\Temp starten, dort koennen Benutzer EXEs/DLLs ablegen, die
    # es aus seinem eigenen Verzeichnis nachladen wuerde.
    inner = f"""$slug   = '{slug}'
$tmp    = "$env:TEMP\\$slug-setup-{nonce}.exe"
$wantSha = '{setup_sha}'
$url    = '{_ps_quote(setup_url)}'
$base   = '{_ps_quote(proxy_url)}'
$secret = '{_ps_quote(reg_secret)}'
$aid    = '{_ps_quote(agent_id)}'
# Setup schreibt seinen Fehlergrund (Secret bereits geschwaerzt) hierhin
$errf   = Join-Path $env:TEMP ($slug.ToLower() + '_setup_error.txt')

_sfProgress 'Lade Setup herunter'
& curl.exe -sS -L --max-time 300 -o $tmp $url
if ($LASTEXITCODE -ne 0) {{ throw "download failed (curl exit=$LASTEXITCODE)" }}
$size = (Get-Item $tmp -ErrorAction SilentlyContinue).Length
if (-not $size -or $size -lt 1000000) {{ throw "downloaded file too small ($size bytes)" }}
if ($wantSha) {{
    $gotSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLower()
    if ($gotSha -ne $wantSha) {{
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw "Setup-Pruefsumme stimmt nicht (erwartet $wantSha, erhalten $gotSha)"
    }}
}}

# Tray erst nach erfolgreichem Download beenden — vorher waere er bei
# einem Download-Fehler grundlos weg
_sfProgress 'Tray wird beendet'
Get-Process $slug -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 2

$sargs = @("--proxy-url",$base,"--reg-secret",$secret,"--agent-id",$aid)
$ok = $false
for ($try = 1; $try -le 3; $try++) {{
    Remove-Item $errf -Force -ErrorAction SilentlyContinue
    _sfProgress "Starte Setup ($size Bytes), Versuch $try"
    $p = Start-Process -FilePath $tmp -ArgumentList $sargs -Wait -PassThru -WindowStyle Hidden
    $_sfExitCode = $p.ExitCode
    _sfProgress "SETUP_EXIT=$($p.ExitCode)"
    if ($p.ExitCode -eq 0) {{ $ok = $true; break }}
    $err = if (Test-Path $errf) {{ ((Get-Content $errf) -join ' ').Trim() }} else {{ '' }}
    if ($err) {{ _sfProgress "Setup-Fehler: $err" }}
    # 429 vom Register-Endpoint: kurz warten und erneut versuchen
    if ($err -notmatch 'Zu viele Versuche' -or $try -eq 3) {{ break }}
    _sfProgress 'Server drosselt Registrierungen, neuer Versuch in 75 s'
    Start-Sleep -Seconds 75
}}
Remove-Item $tmp -Force -ErrorAction SilentlyContinue

if (-not $ok) {{
    $_sfSuccess = $false
    # Setup hat den Tray beendet, aber nicht wieder gestartet: in der Sitzung
    # des angemeldeten Benutzers neu starten (gleicher Weg wie das Setup)
    try {{
        $exe = Join-Path $env:ProgramFiles "$slug\\$slug.exe"
        $user = (Get-CimInstance Win32_ComputerSystem).UserName
        if ((Test-Path $exe) -and $user -and -not (Get-Process $slug -ErrorAction SilentlyContinue)) {{
            $task = "$slug-RelaunchOnce"
            Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
            $action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $env:SystemRoot
            $trigger = New-ScheduledTaskTrigger -AtStartup
            $principal = New-ScheduledTaskPrincipal -UserId $user -RunLevel Limited -LogonType Interactive
            Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
            Start-ScheduledTask -TaskName $task
            Start-Sleep -Seconds 2
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
            _sfProgress "Tray nach fehlgeschlagenem Update wieder gestartet ($user)"
        }}
    }} catch {{ _sfProgress "Tray-Neustart fehlgeschlagen: $($_.Exception.Message)" }}
}}
"""
    bootstrap = await _build_script_and_bootstrap(inner, job_id)
    await _deliver_command_bg(
        agent_id, agent.get("hostname") or "", package_name, display_name,
        bootstrap, "install", "client_update", log_id=log_id,
    )
    return {
        "ok": True,
        "agent_id": agent_id,
        "target_version": target_version,
        "log_id": log_id,
        "status": "started",
    }


@router.post("/admin/api/agents/{agent_id}/update-client")
async def update_client_for_agent(
    agent_id: str, admin: dict = Depends(_require_admin),
    triggered_by: str | None = None,
):
    """Pushed das aktuelle Setup.exe auf einen Agent via run_command.

    Eigener PS-Wrapper (NICHT das Tactical "Kiosk Install"-Script — das ist
    fuer Neuinstallationen, funktioniert aber bei Updates nicht zuverlaessig
    weil WebClient/Invoke-WebRequest auf manchen Hosts bei TLS-Renegotiation
    nur den Error-Body schreiben statt der EXE). Hier curl.exe als Download
    (Win 1803+), das ist robust. Setup.exe killt selbst die laufende
    Tray-App, ueberschreibt die Files in-place und startet den neuen Tray.

    Wird in die client-Lane der Warteschlange eingereiht (eigene Spur,
    wartet nicht auf Installer). Zustellung per Bootstrap, Ergebnis per
    Callback. Telemetrie-Auto-Complete in update_agent_telemetry bleibt als
    zusaetzliches Sicherheitsnetz.
    """
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    agent = await database.get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent nicht gefunden")

    # Bei direktem (internen) Aufruf aus bulk_update_client ist `admin` das
    # rohe Depends-Objekt, kein dict — `.get()` darauf warf AttributeError
    # und liess jeden Bulk-Sweep VOR dem action_log-Create scheitern.
    if triggered_by:
        trig = triggered_by
    elif isinstance(admin, dict):
        trig = f"admin:{admin.get('username') or 'admin'}"
    else:
        trig = "admin:bulk"

    # Konfigurationsfehler sofort melden, nicht erst beim Zustellen
    _cur, _url, _sec, _slug, target_version = await _check_client_update_prereqs()

    import action_queue
    hostname = agent.get("hostname") or ""
    res = await action_queue.enqueue(
        agent_id, hostname,
        {"name": f"client-update:{target_version}",
         "display_name": f"Tray-Update auf {target_version}",
         "type": "client_update"},
        "install",
        priority=database.priority_for(trig), triggered_by=trig,
        metadata=json.dumps({"target_version": target_version}),
    )
    out = {"ok": True, "agent_id": agent_id, "hostname": hostname,
           "target_version": target_version, "log_id": res.get("log_id")}
    if res.get("duplicate"):
        out.update(duplicate=True, queued=res.get("status") == "queued",
                   message=f"Tray-Update fuer {hostname} ist bereits offen.")
    elif res.get("started"):
        out.update(queued=False, status="started",
                   message=f"Tray-Update fuer {hostname} gestartet.")
    else:
        out.update(queued=True, status="queued",
                   message=f"Tray-Update fuer {hostname} vorgemerkt — startet, sobald der Agent erreichbar ist.")
    return out


def _make_random_token() -> str:
    import secrets as _secrets
    return _secrets.token_hex(32)


class BulkUpdateClientBody(BaseModel):
    agent_ids: list[str] = Field(default_factory=list, max_length=500)
    only_outdated: bool = True


@router.post("/admin/api/agents/bulk-update-client",
             dependencies=[Depends(_require_admin)])
async def bulk_update_client(body: BulkUpdateClientBody):
    """Pusht Setup.exe auf eine Liste von Agents.

    Wenn `only_outdated=True` (Default), werden Agents auf der aktuellen
    Build-Version uebersprungen. Wenn `agent_ids` leer ist, wird die ganze
    Flotte adressiert (mit `only_outdated`-Filter).
    """
    current = await database.get_current_build()
    if not current or current.get("status") != "success":
        raise HTTPException(status_code=400, detail="Kein aktueller Build vorhanden.")
    target_version = current.get("version")

    # Agent-Liste bestimmen
    agents = await database.get_agents()
    if body.agent_ids:
        wanted = set(body.agent_ids)
        agents = [a for a in agents if a["agent_id"] in wanted]
    if body.only_outdated:
        agents = [a for a in agents if (a.get("client_version") or "") != target_version]

    dispatched = 0
    queued = 0
    skipped = 0
    failed: list[str] = []
    for a in agents:
        if not _AGENT_ID_RE.fullmatch(a["agent_id"]):
            skipped += 1
            continue
        try:
            r = await update_client_for_agent(
                a["agent_id"], triggered_by="admin:bulk-update",
            )
            if isinstance(r, dict) and r.get("duplicate"):
                skipped += 1
            elif isinstance(r, dict) and r.get("queued"):
                queued += 1
            else:
                dispatched += 1
        except HTTPException as e:
            # 409 (bereits queued/pending) -> skipped, andere -> failed
            if e.status_code == 409:
                skipped += 1
            else:
                failed.append(f"{a.get('hostname')}: {e.detail}")
        except Exception as e:
            failed.append(f"{a.get('hostname')}: {e}")

    return {
        "ok": True,
        "target_version": target_version,
        "dispatched": dispatched,
        "queued": queued,
        "skipped": skipped,
        "failed": failed,
    }


# ── Winget ────────────────────────────────────────────────────────────────────


class WingetSearchResult(BaseModel):
    id: str
    name: str
    publisher: str
    latest_version: str
    source: str
    enabled: bool


class WingetActivateRequest(BaseModel):
    id: str = Field(min_length=1, max_length=200)
    display_name: str = Field(min_length=1, max_length=80)
    category: str = Field(default="Allgemein", min_length=1, max_length=40)
    publisher: str = Field(default="", max_length=120)
    latest_version: str = Field(default="", max_length=50)
    scope: str = Field(default="auto")

    @field_validator("id")
    @classmethod
    def _check_id(cls, v: str) -> str:
        if not _WINGET_ID_RE.fullmatch(v):
            raise ValueError("Ungültige winget-PackageIdentifier")
        return v

    @field_validator("display_name", "category")
    @classmethod
    def _check_text(cls, v: str) -> str:
        if not _TEXT_RE.fullmatch(v):
            raise ValueError("Text enthält ungültige Zeichen")
        return v

    @field_validator("publisher", "latest_version")
    @classmethod
    def _check_optional(cls, v: str) -> str:
        if v and not _NO_CTRL_RE.fullmatch(v):
            raise ValueError("Feld enthält Steuerzeichen")
        return v

    @field_validator("scope")
    @classmethod
    def _check_scope(cls, v: str) -> str:
        if v not in ("auto", "machine", "user"):
            raise ValueError("scope muss auto, machine oder user sein")
        return v


@router.get(
    "/admin/api/winget/search",
    response_model=list[WingetSearchResult],
    dependencies=[Depends(_require_admin)],
)
async def winget_search(q: str = Query(default="", min_length=0, max_length=100)):
    """Sucht im Microsoft winget-Catalog. Leere Query liefert leere Liste."""
    if not q.strip():
        return []
    try:
        results = await winget_catalog.search(q)
    except Exception:
        logger.exception("winget catalog search failed")
        raise HTTPException(status_code=502, detail="winget-Catalog nicht erreichbar")

    enabled_ids = await database.get_whitelisted_winget_ids()
    return [
        WingetSearchResult(
            id=r["id"],
            name=r["name"],
            publisher=r["publisher"],
            latest_version=r["latest_version"],
            source=r["source"],
            enabled=r["id"] in enabled_ids,
        )
        for r in results
    ]


@router.post("/admin/api/winget/activate", dependencies=[Depends(_require_admin)])
async def winget_activate(body: WingetActivateRequest):
    """
    Whitelistet ein winget-Paket. Falls Felder nicht angegeben sind, werden
    sie aus dem Catalog nachgeholt.
    """
    name = body.display_name
    publisher = body.publisher
    latest_version = body.latest_version
    if not name or not publisher or not latest_version:
        try:
            details = await winget_catalog.get_details(body.id)
        except Exception:
            details = None
        if details:
            name = name or details["name"]
            publisher = publisher or details["publisher"]
            latest_version = latest_version or details["latest_version"]

    await database.upsert_winget_package(
        name=body.id,
        display_name=name or body.id,
        category=body.category,
        publisher=publisher or None,
        version_pin=None,
        winget_scope=body.scope,
    )
    # Policy rollout_default_staged: wenn aktiv, neues winget-Paket
    # automatisch als staged markieren.
    try:
        default_staged = (
            (await runtime_value("rollout_default_staged")) or "false"
        ).lower() in ("true", "1", "yes", "on")
        if default_staged:
            await database.update_package_staged(body.id, True)
    except Exception:
        pass
    rows = await database.get_packages()
    return {"ok": True, "total": len(rows)}


class WingetScopeRequest(BaseModel):
    scope: str

    @field_validator("scope")
    @classmethod
    def _check_scope(cls, v: str) -> str:
        if v not in ("auto", "machine", "user"):
            raise ValueError("scope muss auto, machine oder user sein")
        return v


@router.patch("/admin/api/winget/{name}/scope", dependencies=[Depends(_require_admin)])
async def winget_update_scope(name: str, body: WingetScopeRequest):
    if not _WINGET_ID_RE.fullmatch(name):
        raise HTTPException(status_code=400, detail="Ungültige winget-ID")
    pkg = await database.get_package(name)
    if not pkg or pkg.get("type") != "winget":
        raise HTTPException(status_code=404, detail="winget-Paket nicht gefunden")
    await database.update_winget_scope(name, body.scope)
    return {"ok": True, "scope": body.scope}


@router.get("/admin/api/winget/discovery", dependencies=[Depends(_require_admin)])
async def winget_discovery():
    """
    Liefert die Discovery-Liste:
      - Primary: winget-IDs aus agent_winget_state, die nicht whitelisted sind
      - Bonus: Tactical-software-scan Display-Namen aus discovery_enrichment
               (mit aufgelöstem winget_id + confidence)
    Beide Quellen werden zu einer gemischten Liste kombiniert.
    """
    primary = await database.query_winget_discovery()
    bonus = await database.query_software_discovery()

    # Primary in Map für O(1) Dedup
    primary_ids = {row["winget_id"] for row in primary}

    items = []
    for row in primary:
        items.append({
            "source":         "winget_scan",
            "winget_id":      row["winget_id"],
            "display_name":   row["winget_id"],  # ohne enrichment-Hilfe nur die ID
            "install_count":  row["install_count"],
            "sample_version": row.get("sample_version") or "",
            "confidence":     "high",  # winget-scan = direkter Treffer
        })

    for row in bonus:
        wid = row.get("winget_id")
        if wid and wid in primary_ids:
            # Bereits via primary abgedeckt, dem Bonus-Eintrag nichts neues
            continue
        items.append({
            "source":         "tactical_scan",
            "winget_id":      wid or "",
            "display_name":   row["display_name"],
            "install_count":  row["install_count"],
            "sample_version": "",
            "confidence":     row.get("confidence") or "none",
        })

    return {"items": items, "total": len(items)}


@router.get("/admin/api/winget/discovery-count", dependencies=[Depends(_require_admin)])
async def winget_discovery_count():
    """Zahl für das Header-Banner. Billig, einmal pro Page-Load."""
    count = await database.get_winget_discovery_count()
    return {"count": count}


@router.post("/admin/api/winget/rescan/{agent_id}", dependencies=[Depends(_require_admin)])
async def winget_rescan(agent_id: str):
    """
    Triggert einen sofortigen targeted Re-Scan eines Agents. Setzt die
    Fehlerzaehler zurück, damit ein Agent mit vielen Fehlversuchen wieder
    im normalen Takt der laufenden Inventur landet.
    """
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungültige Agent-ID")
    agent = await database.get_agent(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent nicht gefunden")

    await database.reset_scan_failures(agent_id)
    # Beide Scanner im Hintergrund starten
    _spawn_bg(winget_scanner.scan_agent(agent_id))
    import choco_scanner
    _spawn_bg(choco_scanner.scan_agent(agent_id))
    return {"ok": True, "started": True}


@router.post("/admin/api/winget/run-nightly", dependencies=[Depends(_require_admin)])
async def winget_run_nightly_now():
    """Manueller Trigger: Inventur sofort fuer alle Agents, die im RMM online
    sind — ohne Faelligkeits-Pruefung und ohne Obergrenze pro Lauf.
    (Pfad historisch 'run-nightly', bleibt fuer bestehende Aufrufer.)"""
    _spawn_bg(inventory_scan.run_inventory_scan(force=True, limit=None))
    return {"ok": True, "started": True}


@router.post("/admin/api/winget/run-enrichment", dependencies=[Depends(_require_admin)])
async def winget_run_enrichment_now():
    """Manueller Trigger für den Enrichment-Job."""
    _spawn_bg(winget_enrichment.run_enrichment_job())
    return {"ok": True, "started": True}


class WingetUninstallOnAgentRequest(BaseModel):
    winget_id: str = Field(min_length=1, max_length=200)

    @field_validator("winget_id")
    @classmethod
    def _check_id(cls, v: str) -> str:
        if not _WINGET_ID_RE.fullmatch(v):
            raise ValueError("Ungültige winget-PackageIdentifier")
        return v


@router.post("/admin/api/agents/{agent_id}/winget-uninstall")
async def winget_uninstall_on_agent(
    agent_id: str, body: WingetUninstallOnAgentRequest,
    admin: dict = Depends(_require_admin),
):
    """
    Deinstalliert ein winget-Paket auf einem Agent — funktioniert auch wenn
    das Paket NICHT in der Softshelf-Whitelist steht. Wird vom Agent-Detail
    benutzt um unerwünschte Software via `winget uninstall --id <ID>` direkt
    aufzuräumen.

    Laeuft ueber die Warteschlange: winget uninstall haengt am selben
    Windows-Installer-Mutex wie jede Installation.
    """
    import action_queue

    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    agent = await _resolve_agent(agent_id)

    wid = body.winget_id
    pkg = await database.get_package(wid)
    display_name = pkg["display_name"] if pkg else wid
    trig = f"admin:{(admin or {}).get('username') or 'admin'}"
    res = await action_queue.enqueue(
        agent_id, agent["hostname"],
        {"name": wid, "display_name": display_name, "type": "winget"},
        "uninstall",
        priority=database.PRIO_INTERACTIVE, triggered_by=trig,
        request={"adhoc": True},
    )
    if res.get("duplicate") and res.get("action") != "uninstall":
        raise HTTPException(
            status_code=409,
            detail=f"Für '{display_name}' ist bereits eine andere Aktion offen ({res.get('action')}).",
        )
    out = {"ok": True, "agent": agent["hostname"], "log_id": res.get("log_id"),
           "queued": bool(res.get("duplicate") or not res.get("started"))}
    if out["queued"] and res.get("position"):
        out["position"] = res["position"]
        out["message"] = (f"'{display_name}' ist in der Warteschlange (Position "
                          f"{res['position']})" + (f", startet nach '{res['current']}'." if res.get("current") else "."))
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Workflows — CRUD + Run-Management
# ─────────────────────────────────────────────────────────────────────────────

import json as _json
import workflow_engine


class WorkflowStep(BaseModel):
    type: str
    label: str = ""
    payload: dict = {}
    on_failure: str = "abort"
    timeout: int = 3600

    @field_validator("type")
    @classmethod
    def _check_type(cls, v: str) -> str:
        if v not in ("install", "script", "reboot"):
            raise ValueError("type muss install, script oder reboot sein")
        return v

    @field_validator("on_failure")
    @classmethod
    def _check_policy(cls, v: str) -> str:
        if v not in ("abort", "skip") and not re.fullmatch(r"retry:[1-5]", v):
            raise ValueError("on_failure muss abort, skip oder retry:N sein")
        return v

    @model_validator(mode="after")
    def _check_payload(self):
        self.payload = _validate_step_payload(self.type, self.payload or {})
        self.label = (self.label or "")[:200]
        self.timeout = max(30, min(int(self.timeout or 3600), 7 * 86400))
        return self


def _wf_int(p: dict, key: str, lo: int, hi: int, default: int) -> int:
    v = p.get(key, default)
    if v is None or v == "":
        v = default
    if isinstance(v, bool):
        raise ValueError(f"{key} muss eine Zahl sein")
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError(f"{key} muss eine Zahl sein")
    if n < lo or n > hi:
        raise ValueError(f"{key} muss zwischen {lo} und {hi} liegen")
    return n


def _wf_str(p: dict, key: str, max_len: int) -> str | None:
    v = p.get(key)
    if v is None:
        return None
    if not isinstance(v, str):
        raise ValueError(f"{key} muss Text sein")
    if len(v) > max_len:
        raise ValueError(f"{key} ist zu lang (max. {max_len} Zeichen)")
    return v


def _validate_step_payload(step_type: str, p: dict) -> dict:
    """Prueft den Payload eines Workflow-Steps typgerecht und verwirft
    unbekannte Schluessel. Der Payload landet spaeter in PowerShell-Code,
    Kiosk-Dialogen und Admin-HTML, darf also nur erwartete Typen tragen."""
    if not isinstance(p, dict):
        raise ValueError("payload muss ein Objekt sein")
    out: dict = {}
    if step_type == "install":
        name = _wf_str(p, "package_name", 200)
        if name is not None:
            out["package_name"] = name
        pin = _wf_str(p, "version_pin", 100)
        if pin:
            out["version_pin"] = pin
        dn = _wf_str(p, "display_name", 200)
        if dn:
            out["display_name"] = dn
    elif step_type == "script":
        code = _wf_str(p, "code", 200_000)
        out["code"] = code or ""
        out["timeout"] = _wf_int(p, "timeout", 30, 3600, 120)
        for key in ("script_name", "name"):
            v = _wf_str(p, key, 200)
            if v:
                out[key] = v
    elif step_type == "reboot":
        out["countdown"] = _wf_int(p, "countdown", 60, 86400, 300)
        out["max_deferrals"] = _wf_int(p, "max_deferrals", 0, 10, 3)
        out["force_after_hours"] = _wf_int(p, "force_after_hours", 1, 72, 8)
        msg = _wf_str(p, "message", 500)
        if msg is not None:
            out["message"] = msg
    return out


class WorkflowBody(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    steps: list[WorkflowStep] = []
    kiosk_enabled: bool = False
    kiosk_description: str = Field(default="", max_length=2000)


class StartWorkflowBody(BaseModel):
    workflow_id: int


@router.get("/admin/api/workflows", dependencies=[Depends(_require_admin)])
async def list_workflows():
    """Alle Workflows, sortiert nach Name."""
    rows = await database.get_workflows()
    for r in rows:
        try:
            r["steps"] = _json.loads(r.get("steps") or "[]")
        except Exception:
            r["steps"] = []
    return rows


@router.post("/admin/api/workflows", dependencies=[Depends(_require_admin)])
async def create_workflow(body: WorkflowBody):
    """Neuen Workflow anlegen."""
    steps_json = _json.dumps([s.model_dump() for s in body.steps])
    try:
        wid = await database.create_workflow(
            body.name, body.description, steps_json,
            kiosk_enabled=1 if body.kiosk_enabled else 0,
            kiosk_description=body.kiosk_description or "",
        )
    except Exception as e:
        if "UNIQUE" in str(e):
            raise HTTPException(status_code=409, detail="Ein Workflow mit diesem Namen existiert bereits.")
        raise HTTPException(status_code=500, detail=str(e))
    row = await database.get_workflow(wid)
    if row:
        try:
            row["steps"] = _json.loads(row.get("steps") or "[]")
        except Exception:
            row["steps"] = []
    return row


@router.patch("/admin/api/workflows/{wid}", dependencies=[Depends(_require_admin)])
async def update_workflow(wid: int, body: WorkflowBody):
    """Workflow-Meta + Steps aktualisieren."""
    existing = await database.get_workflow(wid)
    if not existing:
        raise HTTPException(status_code=404, detail="Workflow nicht gefunden")
    steps_json = _json.dumps([s.model_dump() for s in body.steps])
    try:
        await database.update_workflow(
            wid, body.name, body.description, steps_json,
            kiosk_enabled=1 if body.kiosk_enabled else 0,
            kiosk_description=body.kiosk_description or "",
        )
    except Exception as e:
        if "UNIQUE" in str(e):
            raise HTTPException(status_code=409, detail="Ein Workflow mit diesem Namen existiert bereits.")
        raise HTTPException(status_code=500, detail=str(e))
    row = await database.get_workflow(wid)
    if row:
        try:
            row["steps"] = _json.loads(row.get("steps") or "[]")
        except Exception:
            row["steps"] = []
    return row


@router.delete("/admin/api/workflows/{wid}", dependencies=[Depends(_require_admin)])
async def delete_workflow(wid: int):
    """Workflow loeschen. 409 wenn noch aktive Runs laufen."""
    existing = await database.get_workflow(wid)
    if not existing:
        raise HTTPException(status_code=404, detail="Workflow nicht gefunden")
    try:
        await database.delete_workflow(wid)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"ok": True}


@router.post("/admin/api/workflows/{wid}/clone", dependencies=[Depends(_require_admin)])
async def clone_workflow(wid: int):
    """Workflow inklusive Steps duplizieren. Name = '<orig> (Kopie)',
    bei Namens-Konflikt wird durchnummeriert. kiosk_enabled wird auf 0
    gesetzt damit der Klon nicht versehentlich sofort live im Tray
    sichtbar ist — Admin muss bewusst aktivieren."""
    src = await database.get_workflow(wid)
    if not src:
        raise HTTPException(status_code=404, detail="Workflow nicht gefunden")
    existing_names = {w["name"] for w in await database.get_workflows()}
    base = f"{src['name']} (Kopie)"
    candidate = base
    n = 2
    while candidate in existing_names:
        candidate = f"{base} {n}"
        n += 1
        if n > 999:
            raise HTTPException(status_code=409, detail="Zu viele Kopien")
    try:
        new_id = await database.create_workflow(
            candidate,
            src.get("description") or "",
            src.get("steps") or "[]",
            kiosk_enabled=0,
            kiosk_description=src.get("kiosk_description") or "",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    row = await database.get_workflow(new_id)
    if row:
        try:
            row["steps"] = _json.loads(row.get("steps") or "[]")
        except Exception:
            row["steps"] = []
    return row


@router.get("/admin/api/workflows/{wid}/runs", dependencies=[Depends(_require_admin)])
async def get_workflow_runs(wid: int, limit: int = Query(default=50, ge=1, le=500)):
    """Letzte Runs fuer einen Workflow."""
    existing = await database.get_workflow(wid)
    if not existing:
        raise HTTPException(status_code=404, detail="Workflow nicht gefunden")
    async with database._db() as db:
        db.row_factory = __import__("aiosqlite").Row
        async with db.execute(
            "SELECT r.id, r.workflow_id, r.agent_id, r.hostname, "
            "       r.current_step, r.status, r.step_state, "
            "       r.step_deadline_at, r.started_at, r.created_by, r.updated_at "
            "FROM workflow_runs r "
            "WHERE r.workflow_id = ? "
            "ORDER BY r.id DESC LIMIT ?",
            (wid, limit),
        ) as cur:
            rows = [dict(r) for r in await cur.fetchall()]
    return rows


@router.post("/admin/api/agents/{agent_id}/start-workflow")
async def start_workflow_on_agent(
    agent_id: str, body: StartWorkflowBody, admin: dict = Depends(_require_admin)
):
    """Startet einen Workflow auf einem Agent. 409 wenn bereits ein Run laeuft."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    agent = await _resolve_agent(agent_id)
    wf = await database.get_workflow(body.workflow_id)
    if not wf:
        raise HTTPException(status_code=404, detail="Workflow nicht gefunden")
    admin_user = (admin or {}).get("username") or "admin"
    run_id = await workflow_engine.start_workflow(
        body.workflow_id, agent_id, agent["hostname"],
        created_by=f"admin:{admin_user}",
    )
    return {"ok": True, "run_id": run_id}


@router.delete(
    "/admin/api/workflow-runs/{run_id}",
    dependencies=[Depends(_require_admin)],
)
async def cancel_workflow_run(run_id: int):
    """Bricht einen laufenden Workflow-Run ab."""
    run = await database.get_workflow_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run nicht gefunden")
    await workflow_engine.cancel(run_id)
    return {"ok": True}


@router.post("/admin/api/workflow-runs/{run_id}/pause", dependencies=[Depends(_require_admin)])
async def pause_workflow_run(run_id: int):
    """Pausiert einen laufenden Workflow-Run."""
    await workflow_engine.pause(run_id)
    return {"ok": True}


class WorkflowResumeBody(BaseModel):
    from_step: Optional[int] = Field(default=None, ge=0)


@router.post("/admin/api/workflow-runs/{run_id}/resume", dependencies=[Depends(_require_admin)])
async def resume_workflow_run(
    run_id: int, body: WorkflowResumeBody | None = None
):
    """Setzt einen Workflow-Run fort. Akzeptiert paused/failed/timed_out.
    Optional `from_step` in der Body setzt current_step neu (Skip-forward)."""
    from_step = body.from_step if body else None
    await workflow_engine.resume(run_id, from_step=from_step)
    return {"ok": True}


@router.delete("/admin/api/workflow-runs/{run_id}/delete", dependencies=[Depends(_require_admin)])
async def delete_workflow_run(run_id: int):
    """Loescht einen abgeschlossenen/abgebrochenen Workflow-Run aus der DB."""
    run = await database.get_workflow_run(run_id)
    if not run:
        raise HTTPException(status_code=404)
    if run["status"] in ("pending", "running", "paused"):
        raise HTTPException(status_code=400, detail="Aktive Runs erst abbrechen")
    try:
        async with database._db() as db:
            # action_log.workflow_run_id referenziert workflow_runs(id) ohne
            # ON DELETE-Regel. Bei aktiviertem PRAGMA foreign_keys scheitert das
            # DELETE deshalb an jedem Run, der ueberhaupt etwas getan hat.
            # Verweis loesen statt Protokoll loeschen - die Installationshistorie
            # soll den Run ueberleben.
            await db.execute(
                "UPDATE action_log SET workflow_run_id = NULL WHERE workflow_run_id = ?",
                (run_id,),
            )
            await db.execute("DELETE FROM workflow_runs WHERE id = ?", (run_id,))
            await db.commit()
    except sqlite3.IntegrityError:
        logger.exception("Workflow-Run %s konnte nicht geloescht werden", run_id)
        raise HTTPException(
            status_code=409,
            detail="Run ist noch referenziert und kann nicht geloescht werden",
        )
    return {"ok": True}


@router.get(
    "/admin/api/agents/{agent_id}/workflow-runs",
    dependencies=[Depends(_require_admin)],
)
async def get_agent_workflow_runs(agent_id: str, limit: int = Query(default=20, ge=1, le=200)):
    """Letzte Workflow-Runs eines Agents."""
    if not _AGENT_ID_RE.fullmatch(agent_id):
        raise HTTPException(status_code=400, detail="Ungueltige Agent-ID")
    rows = await database.get_workflow_runs_for_agent(agent_id, limit=limit)
    # job_id im step_state (Reboot-Callback) ist ein Agent-Geheimnis
    for r in rows:
        st = r.get("step_state")
        if isinstance(st, str) and "job_id" in st:
            try:
                d = json.loads(st)
                if isinstance(d, dict):
                    d.pop("job_id", None)
                    r["step_state"] = json.dumps(d)
            except ValueError:
                r["step_state"] = None
        elif isinstance(st, dict):
            st.pop("job_id", None)
    return rows


@router.get("/admin/api/tactical-queue", dependencies=[Depends(_require_admin)])
async def get_tactical_queue():
    """Tactical Command Queue Status — aktive + wartende Commands."""
    from rmm import get_queue_status
    return get_queue_status()
