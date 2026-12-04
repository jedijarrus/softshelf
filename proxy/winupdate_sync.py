"""
Windows-Update-Stand aus dem RMM abgleichen (Tab "Windows Updates").

Das RMM verwaltet die Windows-Updates selbst: Suche, Freigabe nach
Patch-Policy, Installation nach Zeitplan, Neustart. Softshelf liest den
Stand nur ab und stoesst auf Wunsch Suche oder Installation an.

  run_sync()            alle registrierten, nicht gebannten Agents
                        (stuendlich per APScheduler + Button "Jetzt abgleichen")
  sync_agent(id)        ein Agent
  resync_later(id, …)   sync_agent nach Verzoegerungen. Suche und Installation
                        laufen auf dem Agent asynchron, das RMM meldet nichts
                        zurueck — erst der naechste Abgleich zeigt das Ergebnis.

Fehlt dem API-Key die Berechtigung "Manage Windows Updates" (HTTP 403), bricht
der Lauf nach dem ersten Agent ab und markiert ihn als 'forbidden'. Der Tab
zeigt dann einen Hinweis statt leerer Zahlen.
"""
import asyncio
import logging
from collections import Counter
from datetime import datetime, timezone

import httpx

import database
from rmm import RMMPermissionError, get_rmm_client

logger = logging.getLogger("softshelf.winupdate")

CONCURRENCY = 4
SCAN_RESYNC_S = (90, 300)
INSTALL_RESYNC_S = (300, 1200, 2700)

_SEVERITIES = ("Critical", "Important", "Moderate", "Low")

_running = False
_last_run: dict = {}


def is_running() -> bool:
    return _running


def last_run() -> dict:
    return dict(_last_run)


def _parse_date(s) -> str | None:
    """Das RMM liefert 'MM DD YYYY HH:MM' in seiner Zeitzone → 'YYYY-MM-DD HH:MM'."""
    if not s or not isinstance(s, str):
        return None
    try:
        return datetime.strptime(s.strip(), "%m %d %Y %H:%M").strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return None


def _normalize(u: dict) -> dict | None:
    uid = u.get("id")
    if not isinstance(uid, int) or uid <= 0:
        return None
    kb = (u.get("kb") or "").strip() or None
    if kb and kb.isdigit():
        kb = "KB" + kb
    info = None
    for url in (u.get("more_info_urls") or []) + [u.get("support_url")]:
        if isinstance(url, str) and url.startswith("https://"):
            info = url
            break
    if not info and kb and kb[2:].isdigit():
        info = f"https://support.microsoft.com/help/{kb[2:]}"
    sev = u.get("severity")
    cats = u.get("categories") or []
    return {
        "update_id": uid,
        "kb": kb[:40] if kb else None,
        "title": (u.get("title") or "").strip()[:500] or None,
        "severity": sev if sev in _SEVERITIES else None,
        "categories": ", ".join(c for c in cats if isinstance(c, str))[:200] or None,
        "installed": bool(u.get("installed")),
        "downloaded": bool(u.get("downloaded")),
        "action": (u.get("action") or "")[:20] or None,
        "result": (u.get("result") or "")[:20] or None,
        "date_installed": _parse_date(u.get("date_installed")),
        "info_url": info[:500] if info else None,
    }


async def sync_agent(agent_id: str) -> str:
    """Holt die Updates eines Agents aus dem RMM. Ergebnis:
    ok | forbidden | not_found | error"""
    try:
        raw = await get_rmm_client().get_winupdates(agent_id)
    except RMMPermissionError:
        await database.set_winupdate_sync_status(
            agent_id, "forbidden", "Berechtigung 'Manage Windows Updates' fehlt")
        return "forbidden"
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        status = "not_found" if code == 404 else "error"
        await database.set_winupdate_sync_status(agent_id, status, f"HTTP {code}")
        return status
    except Exception as e:
        logger.warning("winupdate sync %s: %s", agent_id[:12], e)
        await database.set_winupdate_sync_status(
            agent_id, "error", str(e)[:200] or type(e).__name__)
        return "error"
    rows = [r for r in (_normalize(u) for u in raw if isinstance(u, dict)) if r]
    await database.replace_agent_winupdates(agent_id, rows)
    return "ok"


async def run_sync() -> dict:
    """Ein Abgleich ueber alle registrierten, nicht gebannten Agents."""
    global _running, _last_run
    if _running:
        return {"skipped": "running"}
    _running = True
    started = datetime.now(timezone.utc)
    result: dict = {}
    try:
        agents = await database.get_agents_by_ring("all")
        if not agents:
            result = {"agents": 0}
            return result
        # Erst einer allein: fehlt die Berechtigung, scheitern alle gleich.
        first = await sync_agent(agents[0]["agent_id"])
        if first == "forbidden":
            logger.warning("winupdate sync: RMM verweigert den Zugriff (Berechtigung fehlt)")
            result = {"agents": len(agents), "forbidden": True}
            return result
        sem = asyncio.Semaphore(CONCURRENCY)

        async def _one(a: dict) -> str:
            async with sem:
                return await sync_agent(a["agent_id"])

        rest = await asyncio.gather(*(_one(a) for a in agents[1:]))
        counts = Counter([first, *rest])
        result = {"agents": len(agents), **counts}
        logger.info("winupdate sync: %s", dict(counts))
        return result
    finally:
        _running = False
        _last_run = {
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **result,
        }


async def resync_later(agent_id: str, delays: tuple[int, ...]) -> None:
    for d in delays:
        await asyncio.sleep(d)
        try:
            await sync_agent(agent_id)
        except Exception as e:
            logger.warning("winupdate resync %s: %s", agent_id[:12], e)
