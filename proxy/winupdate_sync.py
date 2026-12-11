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
  schedule_state(row)   letzter/naechster Installationstermin laut
                        Patch-Einstellung des RMM, "Termin verpasst"

Mit jedem Abgleich kommt auch die fuer den Agent gueltige Patch-Einstellung
(Freigabe nach Schweregrad, Zeitplan, Neustart) mit — ein zweiter Call pro
Agent, best effort.

Fehlt dem API-Key die Berechtigung "Manage Windows Updates" (HTTP 403), bricht
der Lauf nach dem ersten Agent ab und markiert ihn als 'forbidden'. Der Tab
zeigt dann einen Hinweis statt leerer Zahlen.
"""
import asyncio
import json
import logging
from collections import Counter
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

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
    await _sync_policy(agent_id)
    return "ok"


async def _sync_policy(agent_id: str) -> None:
    """Patch-Einstellung des RMM mitnehmen. Best effort: scheitert der Call,
    bleibt der letzte bekannte Stand stehen."""
    getter = getattr(get_rmm_client(), "get_patch_policy", None)
    if getter is None:
        return
    try:
        info = await getter(agent_id)
    except Exception as e:
        logger.debug("winupdate policy %s: %s", agent_id[:12], e)
        return
    await database.set_winupdate_policy(
        agent_id, info.get("policy"), info.get("installed_at"), info.get("timezone"))


# ── Installationstermine aus der Patch-Einstellung ───────────────────────────
# Das RMM prueft stuendlich (Minute 5), ob ein Agent dran ist: Wochentag bzw.
# Monatstag und Stunde in der Zeitzone des Agents, hoechstens einmal pro Tag,
# nur wenn der Agent in dem Moment online ist und freigegebene Updates offen
# hat. Ein Agent, der zur Stunde nicht online ist, wartet bis zum naechsten
# Termin.

_SLOT_MINUTE = 5
_SLOT_LOOKAHEAD_DAYS = 62


def _slot_day_matches(policy: dict, d) -> bool:
    if policy.get("frequency") == "daily":
        return d.weekday() in (policy.get("days") or [])
    if policy.get("frequency") == "monthly":
        want = policy.get("day")
        if not want:
            return False
        if want > 28:
            # wie das RMM: Februar → 28, Monate mit 30 Tagen → 30
            if d.month == 2:
                want = 28
            elif d.month in (4, 6, 9, 11):
                want = 30
        return d.day == want
    return False


def install_slots(policy: dict | None, tz_name: str | None,
                  now: datetime | None = None) -> tuple[datetime | None, datetime | None]:
    """(letzter, naechster) Installationstermin des RMM als aware datetimes in
    der Zeitzone des Agents. (None, None), wenn die Einstellung keine
    automatische Installation vorsieht."""
    if not policy or policy.get("hour") is None or not policy.get("approve"):
        return None, None
    if policy.get("frequency") not in ("daily", "monthly"):
        return None, None
    try:
        tz = ZoneInfo(tz_name) if tz_name else timezone.utc
    except Exception:
        tz = timezone.utc
    local_now = (now or datetime.now(timezone.utc)).astimezone(tz)
    hour = policy["hour"]
    last = nxt = None
    for back in range(_SLOT_LOOKAHEAD_DAYS):
        d = local_now.date() - timedelta(days=back)
        if _slot_day_matches(policy, d):
            cand = datetime(d.year, d.month, d.day, hour, _SLOT_MINUTE, tzinfo=tz)
            if cand <= local_now:
                last = cand
                break
    for fwd in range(_SLOT_LOOKAHEAD_DAYS):
        d = local_now.date() + timedelta(days=fwd)
        if _slot_day_matches(policy, d):
            cand = datetime(d.year, d.month, d.day, hour, _SLOT_MINUTE, tzinfo=tz)
            if cand > local_now:
                nxt = cand
                break
    return last, nxt


def _parse_utc(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def schedule_state(row: dict, now: datetime | None = None) -> dict:
    """Termin-Infos fuer eine Zeile aus database.get_winupdates_overview():

      policy       die Patch-Einstellung (dict) oder None
      last_slot    letzter Termin (ISO mit Offset) oder None
      next_slot    naechster Termin (ISO mit Offset) oder None
      missed       letzter Termin ohne Installationsauftrag des RMM, obwohl
                   schon vorher freigegebene Updates offen waren
    """
    try:
        policy = json.loads(row.get("patch_policy") or "null")
    except ValueError:
        policy = None
    last, nxt = install_slots(policy, row.get("rmm_timezone"), now)
    missed = False
    if last is not None and row.get("approved_open"):
        since = _parse_utc(row.get("approved_open_since"))
        ran = _parse_utc(row.get("rmm_installed_at"))
        # Der Auftrag wird um :05 verschickt; 10 Minuten Luft fuer Laufzeit
        # und Uhrenabweichung.
        slot_utc = last.astimezone(timezone.utc)
        if since is not None and since < slot_utc and (
                ran is None or ran < slot_utc - timedelta(minutes=10)):
            missed = True
    return {
        "policy": policy,
        "last_slot": last.isoformat(timespec="minutes") if last else None,
        "next_slot": nxt.isoformat(timespec="minutes") if nxt else None,
        "missed": missed,
    }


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
