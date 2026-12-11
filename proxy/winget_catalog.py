"""
winget Catalog Wrapper

Lädt die offizielle Microsoft winget-Source-Datei (`source.msix` von
`cdn.winget.microsoft.com/cache/`) einmal pro Tag und queryed die darin
enthaltene SQLite-Index-DB lokal. Das ist die selbe Datei die `winget`
auf jeder Windows-Maschine periodisch zieht — wir umgehen damit komplett
den Tactical-Round-Trip für Catalog-Suchen und bekommen den vollständigen
winget-Source (im Gegensatz zum öffentlichen storeedgefd-Endpoint, das
nur MSStore-Pakete liefert die meist user-scope-only sind).

Cache:
  - Pfad: /app/data/winget_index.db (im Docker-Volume, persistent)
  - TTL:  24 Stunden (passt zum APScheduler-Daily-Job)

Query-API:
  - search(query, limit)  → Liste von dicts mit id/name/publisher/latest_version
  - get_details(id)       → Einzelner dict mit derselben Struktur, oder None
"""
import asyncio
import functools
import io
import logging
import os
import re
import sqlite3
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger("softshelf.winget.catalog")

# Microsoft CDN URL des offiziellen winget-Source-Caches
_CATALOG_URL = "https://cdn.winget.microsoft.com/cache/source.msix"

# winget-PackageIdentifiers von Software die von Windows / Microsoft Update
# gepflegt wird und sich NICHT via `winget upgrade` in-place updaten lässt.
# Symptom wenn man's trotzdem versucht:
#   - „A newer version was found, but the install technology is different
#     from the current version installed."
#   - Exit-Code -1978335189 (INSTALL_NOTHING_TO_UPGRADE) trotz vorhandenem
#     update.
# Diese Pakete bekommen NIE ein "Update verfügbar"-Flag in der Kiosk-Sicht
# und im Admin-Detail. Sie tauchen weiterhin in der installierten Software-
# Liste auf, aber als „wird über Microsoft Update gepflegt".
WINGET_OS_MANAGED = frozenset({
    "Microsoft.Edge",
    "Microsoft.EdgeWebView2Runtime",
    "Microsoft.OneDrive",
    "Microsoft.Office",
    "Microsoft.Office365",
    "Microsoft.365.Apps",
    "Microsoft.VSTOR",
    "Microsoft.VSTOR2010",
    "Microsoft.VisualStudio.2010.OfficeRuntime",
    "Microsoft.Teams",
    "Microsoft.Teams.Classic",
    "Microsoft.MSStore",
    "Microsoft.WindowsTerminal",
    "Microsoft.WindowsStore",
    "Microsoft.PowerShell",
    "Microsoft.DotNet.Runtime.6",
    "Microsoft.DotNet.Runtime.7",
    "Microsoft.DotNet.Runtime.8",
    "Microsoft.DotNet.DesktopRuntime.6",
    "Microsoft.DotNet.DesktopRuntime.7",
    "Microsoft.DotNet.DesktopRuntime.8",
    "Microsoft.DotNet.AspNetCore.6",
    "Microsoft.DotNet.AspNetCore.7",
    "Microsoft.DotNet.AspNetCore.8",
    "Microsoft.VCRedist.2010.x64",
    "Microsoft.VCRedist.2010.x86",
    "Microsoft.VCRedist.2012.x64",
    "Microsoft.VCRedist.2012.x86",
    "Microsoft.VCRedist.2013.x64",
    "Microsoft.VCRedist.2013.x86",
    "Microsoft.VCRedist.2015+.x64",
    "Microsoft.VCRedist.2015+.x86",
})


def is_os_managed(winget_id: str) -> bool:
    """True wenn das Paket zu der Liste OS-managed Microsoft-Pakete gehört
    die nicht via winget in-place upgradable sind. Verwendet in packages.py
    und routes/admin.py um available_version/update_available zu unterdrücken."""
    return (winget_id or "") in WINGET_OS_MANAGED

# Wir cachen die extrahierte SQLite im Docker-data-Volume damit der Cache
# Container-Restarts überlebt
_CACHE_DIR = Path(os.environ.get("WINGET_CACHE_DIR") or "/app/data")
_CACHE_DB = _CACHE_DIR / "winget_index.db"

# Cache-TTL: 24 Stunden — passend zum APScheduler-Daily-Refresh
_CACHE_TTL_SECONDS = 24 * 3600

# Lock damit nicht zwei concurrent Refreshes parallel die Datei zerschießen
_refresh_lock = asyncio.Lock()


def _cache_age_seconds() -> float:
    """Alter des Cache-Files in Sekunden. inf wenn nicht vorhanden."""
    try:
        st = _CACHE_DB.stat()
    except FileNotFoundError:
        return float("inf")
    return time.time() - st.st_mtime


def _is_fresh() -> bool:
    return _cache_age_seconds() < _CACHE_TTL_SECONDS


async def refresh_cache(force: bool = False) -> bool:
    """
    Lädt source.msix runter und extrahiert Public/index.db nach _CACHE_DB.
    Idempotent — bei nicht-stale Cache ein no-op (außer force=True).

    Returns True wenn der Cache nach dem Aufruf fresh ist, False bei
    Download-/Extract-Fehler.
    """
    if not force and _is_fresh():
        return True
    async with _refresh_lock:
        if not force and _is_fresh():
            return True
        logger.info("downloading winget source from %s", _CATALOG_URL)
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0)) as c:
                r = await c.get(_CATALOG_URL)
                r.raise_for_status()
                msix_bytes = r.content
        except httpx.HTTPError as e:
            logger.warning("winget source download failed: %s", e)
            return False
        # Extract + Write in den Thread-Pool: das Deflate ueber das
        # mehrere-hundert-MB-MSIX lief sonst synchron im Event-Loop —
        # und _ensure_cache() feuert auch inline bei Admin-Suchen wenn
        # der Cache >24h alt ist. In dem Moment standen ALLE Requests
        # (Kiosk-Polls, Agent-Callbacks) fuer Sekunden.
        def _extract_and_write() -> int:
            with zipfile.ZipFile(io.BytesIO(msix_bytes)) as z:
                db_bytes = z.read("Public/index.db")
            _CACHE_DIR.mkdir(parents=True, exist_ok=True)
            tmp_path = _CACHE_DB.with_suffix(".db.tmp")
            tmp_path.write_bytes(db_bytes)
            tmp_path.replace(_CACHE_DB)
            return len(db_bytes)

        try:
            db_size = await asyncio.to_thread(_extract_and_write)
        except (zipfile.BadZipFile, KeyError) as e:
            logger.warning("winget source extract failed: %s", e)
            return False
        except OSError as e:
            logger.warning("winget cache write failed: %s", e)
            return False
        logger.info(
            "winget source cached: %d bytes (msix), %d bytes (db)",
            len(msix_bytes), db_size,
        )
        return True


async def _ensure_cache() -> bool:
    """Stellt sicher, dass _CACHE_DB existiert und fresh ist. Returns False
    wenn der Cache unbenutzbar ist (Download fehlgeschlagen UND keine alte
    Datei vorhanden)."""
    if _is_fresh():
        return True
    ok = await refresh_cache()
    if ok:
        return True
    # Stale aber existierend → wir nutzen die alte Datei trotzdem
    return _CACHE_DB.exists()


def _publisher_from_id(package_id: str) -> str:
    """Leitet den Publisher aus der PackageIdentifier ab.

    PackageIdentifiers folgen dem Schema 'Publisher.Name' oder
    'Publisher.Name.Variant'. Wir nehmen den Teil vor dem ersten Punkt.
    """
    if "." in package_id:
        return package_id.split(".", 1)[0]
    return ""


_VERSION_PART_RE = re.compile(r"^(\d+)(.*)$")


_NUM_PREFIX_RE = re.compile(r"^\d+")


def _normalize_version(v: str | None) -> tuple[int, ...] | None:
    """Numerische Version-Komponenten extrahieren, trailing-zero-Komponenten
    strippen. Macht "1.2", "1.2.0", "1.2.0.0", "1.2 (de_de)" alle gleich.
    Returns None wenn keine numerische Komponente extrahierbar ist."""
    if not v:
        return None
    parts: list[int] = []
    for seg in v.split("."):
        m = _NUM_PREFIX_RE.match(seg.strip())
        if not m:
            return None
        parts.append(int(m.group(0)))
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def versions_equivalent(a: str | None, b: str | None) -> bool:
    """True wenn a und b semantisch die gleiche Version sind.
    Fuer Catalog/Fleet-Vergleich: "1.2"=="1.2.0", "11.0.27"=="11.0.27.0 (de_de)"."""
    if (a or "") == (b or ""):
        return True
    na, nb = _normalize_version(a), _normalize_version(b)
    if na is None or nb is None:
        return False
    return na == nb


def is_outdated(installed: str | None, target: str | None) -> bool:
    """Installed-Version < Target-Version, semver-aware. Wenn eine Seite
    nicht parsbar ist, Fallback auf strikten String-Vergleich (verschieden=outdated)."""
    if not installed or not target:
        return False
    if versions_equivalent(installed, target):
        return False
    ni, nt = _normalize_version(installed), _normalize_version(target)
    if ni is None or nt is None:
        return installed != target
    return ni < nt


def latest_version(versions: list[str]) -> str | None:
    """Größte Version aus der Liste (semver-aware). None wenn leer."""
    if not versions:
        return None
    try:
        return max(versions, key=_version_key)
    except Exception:
        return versions[0]


def _version_key(version: str) -> tuple:
    """Best-effort semver-Sort-Key. Vergleicht Versions-Strings nach
    semantischen Regeln: numerische Komponenten werden numerisch verglichen,
    nicht lex (so dass "100.0" > "99.0.1" gilt).
    - Vorabversion ("2.0.0-beta", "3.1rc1") sortiert VOR der Release-Version
      ("2.0.0"); Build-Metadaten ("+abc") zaehlen wie keine Endung.
    - Nicht-numerische Segmente ("Unknown", "latest") sortieren unter jede
      Zahl — sonst gewinnt ein Platzhalter gegen jede echte Version."""
    parts = []
    for segment in (version or "").split("."):
        m = _VERSION_PART_RE.match(segment)
        if m:
            suffix = m.group(2)
            release = 1 if (not suffix or suffix.startswith("+")) else 0
            parts.append((1, int(m.group(1)), release, suffix))
        else:
            parts.append((0, 0, 0, segment))
    return tuple(parts)


def _latest_version(versions: list[str]) -> str:
    """Wählt aus einer Liste Versions-Strings die größte (semver-aware)."""
    if not versions:
        return ""
    try:
        return max(versions, key=_version_key)
    except Exception:
        return versions[0]


def _query_search(query: str, limit: int) -> list[dict[str, Any]]:
    """Synchroner SQLite-Query gegen den lokalen Cache."""
    if not _CACHE_DB.exists():
        return []
    norm = (query or "").lower().strip()
    if not norm:
        return []
    pattern_substr = f"%{norm}%"
    pattern_prefix = f"{norm}%"
    pattern_id_suffix = f"%.{norm}"
    pattern_id_prefix_seg = f"{norm}.%"

    conn = sqlite3.connect(str(_CACHE_DB))
    try:
        cur = conn.cursor()
        # Schritt 1: passende IDs finden + ranken. Wir nehmen pro ID irgendeinen
        # Repräsentanten (max manifest rowid) nur damit die Joins für die
        # Sortierung funktionieren — die Version-Spalte ignorieren wir hier.
        # Ranking-Strategie:
        #   0 = exakter Id- oder Name-Match
        #   1 = Last-Segment der Id matched (z. B. "firefox" → "Mozilla.Firefox")
        #   1 = First-Segment der Id matched (Publisher-Match)
        #   2 = Name beginnt mit Query
        #   3 = Id beginnt mit Query
        #   4 = sonst (Substring-Match)
        cur.execute(
            """
            SELECT i.id, n.name
            FROM manifest m
            JOIN ids   i ON i.rowid = m.id
            JOIN names n ON n.rowid = m.name
            WHERE m.rowid IN (
                SELECT MAX(rowid) FROM manifest GROUP BY id
            )
            AND (LOWER(i.id) LIKE :pat OR LOWER(n.name) LIKE :pat)
            ORDER BY
                CASE
                    WHEN LOWER(i.id)   = :exact THEN 0
                    WHEN LOWER(n.name) = :exact THEN 0
                    WHEN LOWER(i.id)   LIKE :id_suffix THEN 1
                    WHEN LOWER(i.id)   LIKE :id_prefix_seg THEN 1
                    WHEN LOWER(n.name) LIKE :prefix THEN 2
                    WHEN LOWER(i.id)   LIKE :prefix THEN 3
                    ELSE 4
                END,
                i.id
            LIMIT :limit
            """,
            {
                "pat":             pattern_substr,
                "exact":           norm,
                "id_suffix":       pattern_id_suffix,
                "id_prefix_seg":   pattern_id_prefix_seg,
                "prefix":          pattern_prefix,
                "limit":           max(1, min(limit, 100)),
            },
        )
        ranked = cur.fetchall()

        # Schritt 2: für jeden gerankten Treffer die echte neueste Version per
        # semver-Vergleich nachziehen. SQLite hat keine semver-Sortierung, also
        # holen wir alle Versionen pro ID und picken die größte in Python.
        results = []
        for pid, name in ranked:
            cur.execute(
                """
                SELECT v.version
                FROM manifest m
                JOIN ids i ON i.rowid = m.id
                JOIN versions v ON v.rowid = m.version
                WHERE i.id = ?
                """,
                (pid,),
            )
            versions = [r[0] for r in cur.fetchall() if r[0]]
            latest = _latest_version(versions)
            results.append({
                "id":             pid,
                "name":           name or pid,
                "publisher":      _publisher_from_id(pid),
                "latest_version": latest,
                "source":         "winget",
            })
    finally:
        conn.close()

    return results


def _query_details(package_id: str) -> dict[str, Any] | None:
    if not _CACHE_DB.exists():
        return None
    pid = (package_id or "").strip()
    if not pid:
        return None
    conn = sqlite3.connect(str(_CACHE_DB))
    try:
        cur = conn.cursor()
        # Fast-Path exakte ID (nutzt den Index der Microsoft-index.db) —
        # LOWER(i.id) war ein Full-Scan ueber ~400k Manifest-Zeilen und lief
        # im staged-overview pro Paket pro Request. IDs in der Whitelist
        # stammen aus genau diesem Catalog, Case stimmt praktisch immer.
        _sql = """
            SELECT i.id, n.name, v.version
            FROM manifest m
            JOIN ids   i ON i.rowid = m.id
            JOIN names n ON n.rowid = m.name
            JOIN versions v ON v.rowid = m.version
            WHERE {where}
            """
        cur.execute(_sql.format(where="i.id = ?"), (pid,))
        rows = cur.fetchall()
        if not rows:
            cur.execute(_sql.format(where="LOWER(i.id) = LOWER(?)"), (pid,))
            rows = cur.fetchall()
    finally:
        conn.close()
    if not rows:
        return None
    real_id = rows[0][0]
    real_name = next((r[1] for r in rows if r[1]), real_id)
    versions = [r[2] for r in rows if r[2]]
    return {
        "id":             real_id,
        "name":           real_name,
        "publisher":      _publisher_from_id(real_id),
        "latest_version": _latest_version(versions),
        "source":         "winget",
    }


async def search(query: str, limit: int = 30) -> list[dict[str, Any]]:
    """Sucht im Microsoft winget-Catalog. Triggert bei Bedarf einen
    Cache-Refresh."""
    q = (query or "").strip()
    if not q:
        return []
    ok = await _ensure_cache()
    if not ok:
        logger.warning("winget catalog cache unavailable")
        return []
    return await asyncio.to_thread(_query_search, q, limit)


async def get_details(package_id: str) -> dict[str, Any] | None:
    """Holt die Details zu einer spezifischen PackageIdentifier."""
    pid = (package_id or "").strip()
    if not pid:
        return None
    ok = await _ensure_cache()
    if not ok:
        return None
    return await asyncio.to_thread(_query_details, pid)


def _query_versions(package_id: str) -> list[str]:
    if not _CACHE_DB.exists():
        return []
    conn = sqlite3.connect(str(_CACHE_DB))
    try:
        cur = conn.cursor()
        # Fast-Path exakte ID, Fallback case-insensitiv (siehe _query_details)
        _sql = """
            SELECT DISTINCT v.version
            FROM manifest m
            JOIN ids i ON i.rowid = m.id
            JOIN versions v ON v.rowid = m.version
            WHERE {where}
            """
        cur.execute(_sql.format(where="i.id = ?"), (package_id,))
        versions = [r[0] for r in cur.fetchall() if r[0]]
        if not versions:
            cur.execute(_sql.format(where="LOWER(i.id) = LOWER(?)"), (package_id,))
            versions = [r[0] for r in cur.fetchall() if r[0]]
    finally:
        conn.close()
    try:
        versions.sort(key=_version_key, reverse=True)
    except Exception:
        versions.sort(reverse=True)
    return versions


async def get_versions(package_id: str) -> list[str]:
    """Alle verfuegbaren Versionen eines winget-Pakets, absteigend sortiert."""
    pid = (package_id or "").strip()
    if not pid:
        return []
    ok = await _ensure_cache()
    if not ok:
        return []
    return await asyncio.to_thread(_query_versions, pid)


# Fuer die Pruefungen nach einer Deinstallation: welche Eintraege der
# Softwareliste gehoeren NICHT zum Paket, obwohl sie mit seinem Namen beginnen
# ("Contoso Studio" ist nicht "Contoso"), und unter welchen App-Paket-Namen (MSIX)
# installiert der Katalog das Paket.
_PFN_RE = re.compile(r"[A-Za-z0-9.\-]{1,100}_[a-z0-9]{13}")
# Fortsetzungen, die noch zum selben Programm gehoeren: Klammer, Version,
# Architektur. Namen anderer Pakete mit so einer Fortsetzung ("Contoso (de)",
# "Contoso 18") sind Varianten, keine fremden Programme.
_ARP_VARIANT_RE = re.compile(r"\s*[\(\[]|\s+v?\d|\s+(x64|x86|arm64|64-bit|32-bit)\b", re.I)
_ARP_OTHER_MAX = 60


def _query_uninstall_context(package_id: str, display_name: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if not _CACHE_DB.exists():
        return (), ()
    pid = (package_id or "").strip()
    dn = (display_name or "").strip()
    conn = sqlite3.connect(f"file:{_CACHE_DB}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        other: set[str] = set()
        if dn:
            like = dn.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + " %"
            rows = cur.execute(
                """SELECT DISTINCT n.name, i.id FROM manifest m
                   JOIN names n ON n.rowid = m.name
                   JOIN ids   i ON i.rowid = m.id
                   WHERE n.name LIKE ? ESCAPE '\\'""",
                (like,),
            ).fetchall()
            own = {n for n, i in rows if i.lower() == pid.lower()}
            for n, i in rows:
                if i.lower() == pid.lower() or n in own or not n.startswith(dn + " "):
                    continue
                if _ARP_VARIANT_RE.match(n[len(dn):]):
                    continue
                other.add(n)
        pfns = {
            r[0] for r in cur.execute(
                """SELECT DISTINCT p.pfn FROM manifest m
                   JOIN ids i ON i.rowid = m.id
                   JOIN pfns_map pm ON pm.manifest = m.rowid
                   JOIN pfns p ON p.rowid = pm.pfn
                   WHERE i.id = ?""",
                (pid,),
            ).fetchall()
            if r[0] and _PFN_RE.fullmatch(r[0])
        }
    finally:
        conn.close()
    # Kuerzeste zuerst; was mit einem schon erfassten Namen beginnt, ist
    # abgedeckt ("Contoso Studio" deckt "Contoso Studio Tools" mit ab).
    kept: list[str] = []
    for n in sorted(other, key=lambda s: (len(s), s)):
        if not any(n.startswith(k) for k in kept):
            kept.append(n)
    return tuple(kept[:_ARP_OTHER_MAX]), tuple(sorted(pfns))


@functools.lru_cache(maxsize=512)
def _uninstall_context_cached(package_id: str, display_name: str, _mtime: float):
    return _query_uninstall_context(package_id, display_name)


def uninstall_context(package_id: str, display_name: str) -> tuple[list[str], list[str]]:
    """(Namen anderer Katalog-Pakete, die mit display_name + Wort beginnen;
    App-Paket-Familiennamen des Pakets). Leer, wenn der Katalog fehlt.
    Synchron und gecacht pro Katalog-Stand (wenige ms beim ersten Aufruf)."""
    try:
        mtime = _CACHE_DB.stat().st_mtime if _CACHE_DB.exists() else 0.0
        other, pfns = _uninstall_context_cached(package_id or "", display_name or "", mtime)
        return list(other), list(pfns)
    except Exception:
        logger.exception("uninstall_context failed for %s", package_id)
        return [], []
