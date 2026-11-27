"""
Laufende Software-Inventur (winget + choco)

Ersetzt die frueheren Nacht-Scans um 02:00/02:15 UTC: Nachts laufen kaum
Rechner, und der alte Vorfilter (Kiosk-Client in den letzten 5 min gesehen)
liess jeden Rechner ohne angemeldeten Benutzer aus.

Jetzt: der APScheduler ruft `run_inventory_scan()` alle 15 Minuten auf.
Gescannt wird, wer im RMM gerade online ist und faellig ist:

  - noch nie gescannt                          → sofort
  - letzter Lauf ok, aelter als SCAN_EVERY_H   → wieder dran
  - letzter Lauf fehlgeschlagen                → nach RETRY_AFTER_H erneut
  - ab GIVE_UP_AFTER Fehlschlaegen in Folge    → nur noch alle SLOW_RETRY_H

Pro Lauf hoechstens MAX_PER_TICK Agents (aelteste zuerst), damit der
Morgen-Ansturm sich auf mehrere Laeufe verteilt. Pro Agent erst der
winget-Scan, dann der choco-Scan (beide schreiben ihren State selbst).
Ob der Lauf als ok zaehlt, entscheidet der winget-Scan — choco fehlt auf
vielen Rechnern und meldet das nicht als Fehler.
"""
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

import choco_scanner
import database
import winget_scanner
from rmm import get_rmm_client

logger = logging.getLogger("softshelf.inventory")

SCAN_EVERY_H = 20
RETRY_AFTER_H = 2
GIVE_UP_AFTER = 7
SLOW_RETRY_H = 24
MAX_PER_TICK = 30
CONCURRENCY = 10


def _age_hours(ts: str | None, now: datetime) -> float:
    """Alter eines SQLite-datetime('now')-Strings (UTC) in Stunden.
    inf wenn leer oder nicht lesbar."""
    if not ts:
        return float("inf")
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return float("inf")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (now - dt).total_seconds() / 3600


def _is_due(agent: dict, now: datetime) -> bool:
    age = _age_hours(agent.get("auto_scan_at"), now)
    fails = agent.get("auto_scan_failures") or 0
    if fails == 0:
        wait = SCAN_EVERY_H
    elif fails < GIVE_UP_AFTER:
        wait = RETRY_AFTER_H
    else:
        wait = SLOW_RETRY_H
    return age >= wait


async def _scan_one(agent_id: str) -> bool:
    ok = False
    try:
        res = await winget_scanner.scan_agent(agent_id)
        ok = bool(res.get("ok"))
    except Exception as e:
        logger.warning("inventory: winget scan crashed for %s: %s", agent_id, e)
    try:
        await choco_scanner.scan_agent(agent_id)
    except Exception as e:
        logger.warning("inventory: choco scan crashed for %s: %s", agent_id, e)
    await database.record_auto_scan(agent_id, ok)
    return ok


async def run_inventory_scan(
    force: bool = False,
    limit: int | None = MAX_PER_TICK,
    concurrency: int = CONCURRENCY,
) -> dict[str, Any]:
    """
    Ein Inventur-Lauf. `force=True` scannt alle online Agents ohne
    Faelligkeits-Pruefung (manueller Trigger), `limit=None` ohne Obergrenze.
    """
    online = await get_rmm_client().list_online_agent_ids()
    if online is None:
        logger.warning("inventory: RMM-Agentliste nicht abrufbar, Lauf ausgelassen")
        return {"skipped": "rmm_unavailable", "scanned": 0, "ok": 0, "failed": 0}

    now = datetime.now(timezone.utc)
    agents = [
        a for a in await database.get_inventory_scan_agents()
        if a["agent_id"] in online and (force or _is_due(a, now))
    ]
    # Aelteste zuerst (nie gescannt = ganz vorne)
    agents.sort(key=lambda a: -_age_hours(a.get("auto_scan_at"), now))
    waiting = 0
    if limit is not None and len(agents) > limit:
        waiting = len(agents) - limit
        agents = agents[:limit]
    if not agents:
        return {"scanned": 0, "ok": 0, "failed": 0, "waiting": 0}

    sem = asyncio.Semaphore(concurrency)

    async def _one(a: dict) -> bool:
        async with sem:
            return await _scan_one(a["agent_id"])

    logger.info(
        "inventory scan: %d agents (%d online, %d further due), force=%s",
        len(agents), len(online), waiting, force,
    )
    results = await asyncio.gather(*(_one(a) for a in agents))
    ok_count = sum(1 for r in results if r)
    logger.info(
        "inventory scan done: %d ok, %d failed", ok_count, len(results) - ok_count,
    )
    return {
        "scanned": len(results),
        "ok":      ok_count,
        "failed":  len(results) - ok_count,
        "waiting": waiting,
    }
