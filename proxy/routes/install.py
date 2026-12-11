"""
POST /api/v1/install   → Paket installieren
POST /api/v1/uninstall → Paket deinstallieren

Beide Endpoints prüfen:
  1. Paketname ist in der whitelist (vom Admin freigeschaltet)
  2. Agent-ID kommt aus dem signierten Machine Token (kein Cross-Agent-Zugriff)

Choco-Pakete laufen über Tactical's /software/{id}/-Endpoint.
Custom-Pakete (MSI/EXE) werden via /agents/{id}/cmd/ als PowerShell-Job
ausgeführt — Download via signierter URL, dann Install/Uninstall mit den
beim Upload gespeicherten Argumenten.
Winget-Pakete laufen ebenfalls via /agents/{id}/cmd/ mit einem PowerShell-
Wrapper um winget install/upgrade/uninstall. Nach erfolgreicher Aktion
wird ein targeted Re-Scan getriggert damit der Kiosk-State sofort frisch ist.
"""
import asyncio
import logging
import re
import hashlib as _hashlib
import secrets as _secrets
import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, field_validator

import choco_scanner
import database
import plugin_hosts
import winget_scanner
from auth import create_download_token, verify_machine_token
from config import get_settings, runtime_value
from rmm import get_rmm_client
import action_queue

router = APIRouter()
logger = logging.getLogger("softshelf")

_bg_tasks: set[asyncio.Task] = set()


def _spawn_bg(coro) -> asyncio.Task:
    t = asyncio.create_task(coro)
    _bg_tasks.add(t)
    t.add_done_callback(_bg_tasks.discard)
    return t


async def _deliver_command_bg(
    agent_id: str,
    hostname: str,
    package_name: str,
    display_name: str,
    cmd: str,
    action: str,
    pkg_type: str,
    log_id: int | None = None,
    run_as_user: bool = False,
):
    """Unified delivery for all package types. Fire-and-forget.
    Pre-Flight → Bootstrap senden → FERTIG.
    Result comes via callback endpoint — no output parsing here.

    `run_as_user=True` schickt den Befehl an Tactical mit run_as_user-Flag —
    noetig fuer msstore-Apps und winget-per-user-Pakete (LastPass etc).
    Voraussetzung: ein User ist am Agent eingeloggt.
    """
    if log_id:
        try:
            await database.update_action_log_status(log_id, "running")
        except Exception:
            pass

    # Pre-Flight: Agent existiert + online?
    try:
        status = await get_rmm_client().check_agent_status(agent_id)
        if not status["exists"]:
            error_msg = f"Agent existiert nicht in Tactical (Status: {status['status']})"
            logger.warning("%s %s pre-flight failed: %s — %s", pkg_type, action, display_name, error_msg)
            if log_id:
                await _fail_delivery_log(log_id, error_msg)
            return
        if status["status"] == "offline":
            # Agent existiert, ist aber offline → queuen statt failen.
            logger.info("%s %s pre-flight: agent offline → queued — %s", pkg_type, action, display_name)
            if log_id:
                await _queue_or_fail_delivery(
                    log_id, agent_id, hostname, package_name, action, pkg_type,
                    "Agent offline — Command gequeued, wird bei Reconnect zugestellt",
                )
            return
    except Exception as e:
        logger.warning("pre-flight check failed, proceeding anyway: %s", e)

    # Von Hand beendete Auftraege, deren Rechner damals offline war, erst auf
    # dem Rechner stoppen — sonst haengt der neue Auftrag am alten winget-Lock.
    try:
        await run_pending_kills(agent_id)
    except Exception as e:  # noqa: BLE001
        logger.warning("Nachholen von Beenden auf %s: %s", hostname, e)

    # Bootstrap senden — fire-and-forget
    try:
        out = await get_rmm_client().run_command(
            agent_id, cmd, shell="powershell", timeout=60,
            run_as_user=run_as_user,
        )
        if _BOOTSTRAP_HASH_FAIL in str(out or ""):
            # Das geladene Skript war nicht das erzeugte (Bootstrap hat es
            # verworfen) — kein Callback zu erwarten, also sofort Fehler.
            logger.warning(
                "%s %s: Skript-Pruefsumme falsch auf %s — %s",
                pkg_type, action, hostname, display_name,
            )
            if log_id:
                await _fail_delivery_log(
                    log_id, "Skript-Pruefsumme stimmt nicht — Skript nicht ausgefuehrt",
                )
            return
        suffix = " (run_as_user)" if run_as_user else ""
        logger.info("%s %s delivered%s: %s auf %s", pkg_type, action, suffix, display_name, hostname)
    except httpx.ReadTimeout:
        suffix = " (run_as_user)" if run_as_user else ""
        logger.info("%s %s delivered (async)%s: %s auf %s", pkg_type, action, suffix, display_name, hostname)
    except Exception as e:
        error_msg = str(e)[:300]
        logger.warning("%s %s delivery failed: %s auf %s — %s", pkg_type, action, display_name, hostname, error_msg)
        if log_id:
            # Generelle Regel: scheitert die Zustellung, der Agent existiert
            # aber noch in Tactical (typisch: 400 direkt nach Reboot, NATS noch
            # nicht reconnected) → queuen statt failen.
            await _queue_or_fail_delivery(
                log_id, agent_id, hostname, package_name, action, pkg_type, error_msg,
            )


async def _queue_or_fail_delivery(log_id, agent_id, hostname, package_name, action, pkg_type, reason):
    """Zustellung gescheitert: wenn der Agent NOCH in Tactical existiert,
    Action auf 'queued' zuruecksetzen — der Queue-Tick stellt sie zu, sobald
    der Agent wieder online/command-reachable ist. Nur wenn der Agent NICHT
    mehr existiert → echter Fehler (+ Workflow-Advance).

    Ausnahme: Script-Steps (package_name 'workflow:*' bzw. pkg_type 'script')
    kann der Queue-Tick nicht re-dispatchen (kein Whitelist-Paket) → die
    muessen hart failen, sonst haengt der Workflow ewig queued.
    """
    queueable = not (pkg_type == "script" or str(package_name).startswith("workflow:"))
    exists = True
    try:
        st = await get_rmm_client().check_agent_status(agent_id)
        exists = bool(st.get("exists"))
    except Exception:
        exists = True  # im Zweifel queuen statt verlieren

    if exists and queueable:
        try:
            if await database.requeue_action_log(log_id):
                logger.info(
                    "delivery failed, agent existiert → queued: %s %s auf %s (%s)",
                    pkg_type, action, hostname, reason,
                )
                # Workflow-Step am Leben halten: Deadline rausschieben, sonst
                # timed_out bevor der 2-min-Queue-Tick + Reconnect greift.
                try:
                    entry = await database.get_action_log_detail(log_id)
                    run_id = (entry or {}).get("workflow_run_id")
                    if run_id:
                        from datetime import datetime as _dt, timezone as _tz, timedelta as _td
                        new_dl = (_dt.now(_tz.utc) + _td(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
                        await database.update_workflow_run(run_id, step_deadline_at=new_dl)
                except Exception:
                    logger.exception("queue-requeue: workflow-deadline-extend fuer log %s", log_id)
                return
        except Exception:
            logger.exception("requeue_action_log fehlgeschlagen fuer log %s", log_id)

    await _fail_delivery_log(log_id, reason)


async def _fail_delivery_log(log_id: int, error_msg: str):
    """Schliesst ein action_log als error ab und advanced einen ggf.
    angehaengten Workflow-Run sofort.

    Ohne das wartet ein Workflow-Step, dessen Delivery scheiterte (Agent
    offline, Tactical-Fehler), bis zum Step-Timeout statt direkt die
    on_failure-Policy (abort/skip/retry) auszuwerten — bei Install-Steps
    mit Office-Timeout verliert man so 15+ Minuten pro Step.
    """
    try:
        await database.complete_action_log(log_id, "error", error_summary=error_msg)
    except Exception:
        logger.exception("complete_action_log failed for log %s", log_id)
        return
    try:
        entry = await database.get_action_log_detail(log_id)
        run_id = (entry or {}).get("workflow_run_id")
        if run_id:
            import workflow_engine
            await workflow_engine.advance(run_id, log_id, "error")
        # Slot ist frei — naechsten Wartenden anstossen
        action_queue.kick_soon((entry or {}).get("agent_id"))
    except Exception:
        logger.exception("delivery-fail advance failed for log %s", log_id)


class SoftwareRequest(BaseModel):
    package_name: str


class SoftwareResponse(BaseModel):
    status: str
    message: str
    # Warteschlange (optional — alte Trays werten nur status/message aus)
    queued: bool = False
    position: int | None = None
    log_id: int | None = None


KIOSK_MAX_OPEN_ACTIONS = 10

_KIOSK_VERBS = {
    "install": "Installation", "upgrade": "Aktualisierung",
    "uninstall": "Deinstallation", "downgrade": "Zurückstufung",
}


async def _kiosk_guard(agent_id: str, pkg: dict, action: str) -> None:
    """Server-seitige Durchsetzung dessen, was der Kiosk dem Benutzer zeigt.
    Ohne diese Pruefung koennte ein Benutzer mit dem Maschinen-Token die API
    direkt aufrufen und z.B. eine Pflichtsoftware deinstallieren."""
    if int(pkg.get("hidden_in_kiosk") or 0) == 2:
        # Komplett ausgeblendet: wie "nicht freigegeben" behandeln
        raise HTTPException(status_code=404, detail="Paket nicht freigegeben")
    if action == "uninstall" and pkg.get("hide_uninstall"):
        raise HTTPException(
            status_code=403,
            detail="Dieses Paket kann über den Kiosk nicht deinstalliert werden.",
        )
    hidden = int(pkg.get("hidden_in_kiosk") or 0)
    if action in ("install", "upgrade") and (hidden == 1 or pkg.get("staged_rollout")):
        # "Nur wenn installiert" und Staged-Rollout haengen am Zustand des
        # Geraets: dieselbe Sicht wie die Kiosk-Paketliste verwenden, damit
        # der Server nichts zulaesst, was der Kiosk nicht anbietet.
        from routes.packages import list_packages
        try:
            visible = await list_packages({"agent_id": agent_id})
        except HTTPException:
            visible = []
        view = next((p for p in visible if p.name == pkg["name"]), None)
        if view is None:
            raise HTTPException(status_code=404, detail="Paket nicht freigegeben")
        if ((action == "upgrade" or view.installed) and pkg.get("staged_rollout")
                and not view.update_available):
            raise HTTPException(
                status_code=403,
                detail="Das Update für dieses Paket ist für dieses Gerät noch nicht freigegeben.",
            )
    if await database.count_open_actions(agent_id) >= KIOSK_MAX_OPEN_ACTIONS:
        raise HTTPException(
            status_code=429,
            detail="Auf diesem Gerät sind schon viele Aktionen offen. Bitte warten, bis einige fertig sind.",
        )


def _kiosk_queue_response(pkg: dict, hostname: str, action: str, res: dict) -> "SoftwareResponse":
    """Antworttext fuer den Kiosk aus dem Ergebnis von action_queue.enqueue()."""
    name = pkg.get("display_name") or pkg["name"]
    verb = _KIOSK_VERBS.get(action, "Aktion")
    if res.get("duplicate"):
        return SoftwareResponse(
            status=res.get("status") or "queued",
            message=f"Für '{name}' läuft bereits eine Aktion oder sie ist vorgemerkt.",
            queued=res.get("status") == "queued",
            log_id=res.get("log_id"),
        )
    if res.get("started"):
        return SoftwareResponse(
            status="started",
            message=f"{verb} von '{name}' auf {hostname} gestartet. Das kann einige Minuten dauern.",
            log_id=res.get("log_id"),
        )
    pos = res.get("position")
    if res.get("reason") in ("agent_offline", "agent_unknown", "rmm_unreachable"):
        msg = f"{verb} von '{name}' ist vorgemerkt und startet, sobald das Gerät erreichbar ist."
    elif res.get("current"):
        msg = (f"{verb} von '{name}' ist in der Warteschlange (Position {pos}) und startet "
               f"automatisch, sobald '{res['current']}' fertig ist.")
    else:
        msg = f"{verb} von '{name}' ist in der Warteschlange (Position {pos}) und startet gleich."
    return SoftwareResponse(
        status="queued", message=msg, queued=True, position=pos, log_id=res.get("log_id"),
    )


def _is_safe_package_name(name: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9\-_.]{0,99}", name))


async def _public_proxy_url() -> str:
    cfg = get_settings()
    url = await runtime_value("proxy_public_url")
    if url:
        return url.rstrip("/")
    return f"http://{cfg.host}:{cfg.port}"


_PS_SQUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def _ps_quote(s: str) -> str:
    """Escape fuer PowerShell-Single-Quoted-Strings. PowerShell beendet einen
    '...'-String auch an den typografischen Apostrophen U+2018/2019/201A/201B
    — jedes dieser Zeichen wird deshalb verdoppelt, nicht nur das ASCII-'."""
    for q in _PS_SQUOTES:
        s = s.replace(q, q + q)
    return s


def _ps_arg_array(args_str: str) -> str:
    """Splittet Args an Whitespace und baut ein PowerShell-Array-Literal daraus."""
    items = [f"'{_ps_quote(a)}'" for a in args_str.split()]
    return ", ".join(items)


def _ps_registry_check(detection_name: str) -> str:
    """PS-Snippet (kompakt): setzt $sfInstalled und $sfInstalledVersion."""
    # PS -like Wildcards escapen: ` [ ] ? sind Meta-Chars ('*' bleibt bewusst
    # Wildcard, Erkennungsnamen nutzen ihn). Im '...'-String ist der Backtick
    # literal, -like braucht genau EINEN davor (zwei hiessen "literaler
    # Backtick", die Klammer bliebe Wildcard).
    det = _ps_quote(detection_name)
    for ch in ("`", "[", "]", "?"):
        det = det.replace(ch, "`" + ch)
    # HKCU mitscannen: per-user MSIs landen dort. Wenn das Skript als SYSTEM
    # laeuft, gehoert HKCU zu SYSTEM (idR leer) — kein Schaden. Wenn das
    # Skript als User laeuft (run_as_user=True), zeigt HKCU dessen Hive und
    # findet per-user installs.
    return (
        "$sfInstalled=$false;$sfInstalledVersion=$null\n"
        "foreach($rp in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')){\n"
        "  $f=Get-ItemProperty $rp -EA SilentlyContinue|?{$_.DisplayName -like '*" + det + "*'}\n"
        "  if($f){$sfInstalled=$true;$sfInstalledVersion=$f[0].DisplayVersion;break}\n"
        "}\n"
    )


def _ps_event_log_query() -> str:
    """PS-Snippet (kompakt): MsiInstaller Events seit $sfBefore."""
    return (
        "try{$sfEv=Get-WinEvent -FilterHashtable @{ProviderName='MsiInstaller';StartTime=$sfBefore} -MaxEvents 15 -EA SilentlyContinue}catch{$sfEv=@()}\n"
        "if($sfEv.Count -gt 0){\n"
        '  Write-Output "--- MSI Events ---"\n'
        "  $sfEv|%{Write-Output(\"  [{0}] {1}: {2}\"-f $_.TimeCreated.ToString('HH:mm:ss'),$_.Id,($_.Message-split\"`n\")[0].Substring(0,[Math]::Min(($_.Message-split\"`n\")[0].Length,150)))}\n"
        "  if($sfEv|?{$_.Id-eq 11708-or$_.Id-eq 1023}){Write-Output 'FEHLER: MSI meldet fehlgeschlagene Installation';cmd /c \"exit 1\"}\n"
        "}\n"
    )


async def _build_install_command(pkg: dict, agent_id: str) -> str:
    """
    Baut den PowerShell-Command fuer custom-Paket Install.

    Smart Install Flow:
      1. Pre-Check: Registry → schon installiert?
      2. Download + Install mit Timeout
      3. Event-Log Query (MsiInstaller Events)
      4. Post-Check: Registry → jetzt installiert?

    Drei Varianten je nach archive_type / Dateiendung:
      - single MSI    → msiexec /i <tmp> <args> /l*v <log>
      - single EXE    → Start-Process <tmp> <args>
      - archive (zip) → Expand-Archive, Start-Process <entry_point>
    """
    sha = pkg["sha256"]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha or ""):
        raise HTTPException(status_code=500, detail="Paket ohne gueltige Pruefsumme")
    sha_ps = sha.upper()
    filename = pkg["filename"] or f"{sha}.bin"
    ext = filename.rsplit(".", 1)[-1].lower()
    install_args = pkg.get("install_args") or ""
    archive_type = pkg.get("archive_type") or "single"
    detection_name = pkg.get("detection_name") or pkg.get("display_name") or ""
    check_reboot = bool(pkg.get("check_reboot"))

    token = create_download_token(sha, agent_id)
    base = await _public_proxy_url()
    url = f"{base}/api/v1/file/{sha}?token={token}"
    url_quoted = _ps_quote(url)

    nonce = _secrets.token_hex(4)
    install_timeout_s = pkg.get("install_timeout") or 120
    install_timeout_ms = install_timeout_s * 1000

    # Pre-Check: Reboot pending?
    pre_check = ""
    if check_reboot:
        pre_check += (
            "$rbWhy = @()\n"
            "if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') { $rbWhy += 'Windows-Komponenten' }\n"
            "if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') { $rbWhy += 'Windows Update' }\n"
            "$rebootPending = $rbWhy.Count -gt 0\n"
            "if($rebootPending){\n"
            "    $_sfOutput.Add(\"Uebersprungen: Neustart steht aus ($($rbWhy -join ', '))\")\n"
            "    $_sfExitCode = 0\n"
            "    $_sfSuccess = 'skipped'\n"
            "    throw 'Reboot pending'\n"
            "}\n"
        )

    # Pre-Check: schon installiert?
    if detection_name:
        pre_check += (
            _ps_registry_check(detection_name)
            + "if($sfInstalled){_sfProgress \"Pre-Check: Bereits installiert (Version: $sfInstalledVersion)\"}\n"
        )

    # Post-Install-Verify
    post_check = ""
    if detection_name:
        post_check = (
            "Start-Sleep -Seconds 2\n"
            + _ps_registry_check(detection_name)
            + "if($sfInstalled){_sfProgress \"Post-Verify: OK (Version: $sfInstalledVersion)\"}\n"
            + "else{_sfProgress 'Post-Verify: Software nicht in Registry — evtl. anderer Name oder Neustart noetig'}\n"
        )

    # Event-Log Query (MsiInstaller)
    event_log = _ps_event_log_query()

    if archive_type == "archive":
        entry_point = (pkg.get("entry_point") or "").strip()
        if not entry_point:
            raise HTTPException(
                status_code=500, detail="Archive-Paket ohne entry_point"
            )
        entry_win = entry_point.replace("/", "\\")
        ep_quoted = _ps_quote(entry_win)
        ep_lower = entry_point.lower()
        is_ps1 = ep_lower.endswith(".ps1")
        args_array = _ps_arg_array(install_args)
        if is_ps1:
            # .ps1-Entry: powershell.exe -ExecutionPolicy Bypass -File <exe> <args>
            ps_args = "'-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $exe"
            if args_array:
                ps_args += f", {args_array}"
            args_line = (
                r"$proc = Start-Process -FilePath (Join-Path $env:SystemRoot "
                r"'System32\WindowsPowerShell\v1.0\powershell.exe') "
                f"-ArgumentList {ps_args} "
                f"-WorkingDirectory $workDir -PassThru -WindowStyle Hidden"
            )
        else:
            args_line = (
                f"$proc = Start-Process -FilePath $exe -ArgumentList {args_array} "
                f"-WorkingDirectory $workDir -PassThru -WindowStyle Hidden"
                if args_array
                else
                f"$proc = Start-Process -FilePath $exe "
                f"-WorkingDirectory $workDir -PassThru -WindowStyle Hidden"
            )
        parts = [
            "$ErrorActionPreference = 'Continue'\n",
            pre_check,
            "$sfBefore = Get-Date\n",
            f"$zipPath = Join-Path $env:TEMP 'kiosk_install_{nonce}.zip'\n",
            f"$extPath = Join-Path $env:TEMP 'kiosk_install_{nonce}'\n",
            "_sfProgress 'Download laeuft...'\n",
            f"_sfDownload '{url_quoted}' $zipPath\n",
            f"_sfVerify $zipPath '{sha_ps}'\n",
            "_sfProgress 'Download abgeschlossen, entpacke...'\n",
            # .NET ZipFile statt Expand-Archive — wirft nicht bei -LiteralPath
            # auf PS 5.1.26100 (Win11 24H2). Ziel-Dir vorher leeren.
            "if (Test-Path $extPath) { Remove-Item $extPath -Recurse -Force -ErrorAction SilentlyContinue }\n",
            "Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue\n",
            "try {\n",
            "    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extPath)\n",
            "} catch {\n",
            "    Expand-Archive -Path $zipPath -DestinationPath $extPath -Force\n",
            "}\n",
            f"$exe = Join-Path $extPath '{ep_quoted}'\n",
            "if (-not (Test-Path -LiteralPath $exe)) {\n",
            "    Remove-Item $zipPath -Force -ErrorAction SilentlyContinue\n",
            "    Remove-Item $extPath -Recurse -Force -ErrorAction SilentlyContinue\n",
            f"    _sfProgress ('FEHLER: Entry-Point nicht gefunden: ' + '{ep_quoted}')\n",
            '    cmd /c "exit 1"\n',
            "}\n",
            # Split-Path -LiteralPath -Parent wirft auf PS 5.1.26100 (Win11 24H2)
            # mit ParameterBinding-Exception. .NET-API ist robust.
            "$workDir = [System.IO.Path]::GetDirectoryName($exe)\n",
            '_sfProgress "Starte Installer: $exe"\n',
            args_line + "\n",
            f"if (-not $proc.WaitForExit({install_timeout_ms})) {{\n",
            "    try { $proc.Kill() } catch { }\n",
            "    Remove-Item $zipPath -Force -ErrorAction SilentlyContinue\n",
            "    Remove-Item $extPath -Recurse -Force -ErrorAction SilentlyContinue\n",
            f'    _sfProgress "FEHLER: Installer hat nach {install_timeout_s}s nicht geantwortet"\n',
            '    cmd /c "exit 1"\n',
            "}\n",
            "$ec = if ($null -eq $proc.ExitCode) { 0 } else { $proc.ExitCode }\n",
            '_sfProgress "Prozess beendet mit ExitCode $ec"\n',
            "Remove-Item $zipPath -Force -ErrorAction SilentlyContinue\n",
            "Remove-Item $extPath -Recurse -Force -ErrorAction SilentlyContinue\n",
            event_log,
            "if (@(0,1641,3010) -notcontains $ec) {\n",
            '    _sfProgress "WARNUNG: Installer beendete mit ExitCode $ec"\n',
            '    cmd /c "exit $ec"\n',
            "}\n",
            post_check,
        ]
        return "".join(parts)

    # ── single MSI / EXE ──
    tmp_var = "$tmp"
    tmp_init = f"{tmp_var} = Join-Path $env:TEMP 'kiosk_install_{nonce}.{ext}'"
    log_var = f"$logFile = Join-Path $env:TEMP 'kiosk_install_{nonce}.log'"

    if ext == "msi":
        # MSI: verbose log via /l*v
        extra = [f"'{_ps_quote(a)}'" for a in install_args.split()]
        arg_items = ["'/i'", tmp_var] + extra + [f"'/l*v'", "$logFile"]
        args_line = ", ".join(arg_items)
        install_line = (
            r"$proc = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') "
            f"-ArgumentList {args_line} "
            f"-PassThru -WindowStyle Hidden"
        )
        log_read = """
# MSI-Log auslesen bei Fehler
if ((@(0,1641,3010) -notcontains $ec) -and (Test-Path $logFile)) {
    Write-Output "--- MSI Install Log (letzte 30 Zeilen) ---"
    Get-Content $logFile -Tail 30 -ErrorAction SilentlyContinue | ForEach-Object { Write-Output "  $_" }
}
Remove-Item $logFile -Force -ErrorAction SilentlyContinue"""
    else:
        extra = [f"'{_ps_quote(a)}'" for a in install_args.split()]
        if extra:
            args_line = ", ".join(extra)
            install_line = (
                f"$proc = Start-Process -FilePath {tmp_var} "
                f"-ArgumentList {args_line} "
                f"-PassThru -WindowStyle Hidden"
            )
        else:
            install_line = (
                f"$proc = Start-Process -FilePath {tmp_var} "
                f"-PassThru -WindowStyle Hidden"
            )
        log_read = ""
        log_var = ""

    parts = [
        "$ErrorActionPreference = 'Continue'\n",
        pre_check,
        "$sfBefore = Get-Date\n",
        tmp_init + "\n",
        (log_var + "\n") if log_var else "",
        "_sfProgress 'Download laeuft...'\n",
        f"_sfDownload '{url_quoted}' {tmp_var}\n",
        f"_sfVerify {tmp_var} '{sha_ps}'\n",
        f"_sfProgress \"Download abgeschlossen ($([math]::Round((Get-Item {tmp_var}).Length/1MB,1)) MB)\"\n",
        install_line + "\n",
        "_sfProgress 'Installer gestartet...'\n",
        f"if (-not $proc.WaitForExit({install_timeout_ms})) {{\n",
        "    try { $proc.Kill() } catch { }\n",
        f"    Remove-Item {tmp_var} -Force -ErrorAction SilentlyContinue\n",
        f'    _sfProgress "FEHLER: Installer hat nach {install_timeout_s}s nicht geantwortet"\n',
        '    cmd /c "exit 1"\n',
        "}\n",
        "$ec = if ($null -eq $proc.ExitCode) { 0 } else { $proc.ExitCode }\n",
        '_sfProgress "Prozess beendet mit ExitCode $ec"\n',
        f"Remove-Item {tmp_var} -Force -ErrorAction SilentlyContinue\n",
        event_log,
        log_read + "\n" if log_read else "",
        "if (@(0,1641,3010) -notcontains $ec) {\n",
        '    _sfProgress "WARNUNG: Installer beendete mit ExitCode $ec"\n',
        '    cmd /c "exit $ec"\n',
        "}\n",
        post_check,
    ]
    return "".join(parts)


def _build_uninstall_command(
    uninstall_cmd: str, timeout_s: int = 120, detection_name: str = "",
) -> str:
    """PowerShell-Wrapper fuer Uninstall-Command.

    Smart Uninstall Flow:
      1. Pre-Check: Registry → ueberhaupt installiert?
      2. Uninstall mit Timeout
      3. Event-Log Query (MsiInstaller Events)
      4. Post-Check: Registry → wirklich weg?
    """
    safe = _ps_quote(uninstall_cmd)
    timeout_ms = timeout_s * 1000
    det = _ps_quote(detection_name or "")

    pre_check = ""
    event_log = ""

    if det:
        post_check = (
            "Start-Sleep -Seconds 2\n"
            + _ps_registry_check(det)
            + "if($sfInstalled){_sfProgress 'FEHLER: Software noch installiert';cmd /c \"exit 1\"}\n"
            + "else{_sfProgress 'Deinstallation abgeschlossen.'}\n"
        )
    else:
        post_check = "_sfProgress 'Deinstallation abgeschlossen.'\n"

    # Uninstaller-Datei fehlt (z. B. unins000.exe): ist die Software laut
    # Registry auch weg, gibt es nichts zu tun → Erfolg. Steht sie noch drin,
    # verstaendlicher Fehler statt cmd-Exit 1.
    un_exe = _uninstaller_path(uninstall_cmd)
    if un_exe:
        if det:
            missing = (
                _ps_registry_check(det)
                + "if($sfInstalled){_sfProgress \"FEHLER: Uninstaller fehlt ($sfUnExe), Software ist aber noch installiert\";cmd /c \"exit 2\"}\n"
                + "else{_sfProgress \"Uninstaller fehlt ($sfUnExe) und Software ist nicht installiert, nichts zu tun.\";cmd /c \"exit 0\"}\n"
            )
        else:
            missing = "_sfProgress \"FEHLER: Uninstaller fehlt ($sfUnExe)\";cmd /c \"exit 2\"\n"
        pre_check = (
            "$sfUnExe = [Environment]::ExpandEnvironmentVariables('" + _ps_quote(un_exe) + "')\n"
            "$sfRun = Test-Path -LiteralPath $sfUnExe\n"
            "if(-not $sfRun){\n" + missing + "}\n"
            "if($sfRun){\n"
        )

    parts = [
        "$ErrorActionPreference = 'Continue'\n",
        pre_check,
        "$sfBefore = Get-Date\n",
        f"_sfProgress 'Starte Uninstall ({timeout_s}s Timeout)'\n",
        "try {\n",
        f"    $proc = Start-Process -FilePath cmd.exe -ArgumentList '/c','{safe}' -PassThru -WindowStyle Hidden\n",
        f"    if (-not $proc.WaitForExit({timeout_ms})) {{\n",
        "        try { $proc.Kill() } catch { }\n",
        "        _sfProgress 'FEHLER: Uninstaller hat nach " + str(timeout_s) + "s nicht geantwortet'\n",
        '        cmd /c "exit 1"\n',
        "    } else {\n",
        "        $ec = if ($null -eq $proc.ExitCode) { 0 } else { $proc.ExitCode }\n",
        '        _sfProgress "Prozess beendet mit ExitCode $ec"\n',
        "        if ($ec -ne 0 -and $ec -ne 3010 -and $ec -ne 1605) {\n",
        '            _sfProgress "FEHLER: Uninstaller beendete mit ExitCode $ec"\n',
        '            cmd /c "exit $ec"\n',
        "        }\n",
        "    }\n",
        "} catch {\n",
        '    _sfProgress "FEHLER: $($_.Exception.Message)"\n',
        '    cmd /c "exit 1"\n',
        "}\n",
        event_log,
        post_check,
        "}\n" if un_exe else "",
    ]
    return "".join(parts)


_UNINSTALLER_RE = re.compile(r'^\s*(?:"([^"]+)"|(\S+))')


def _uninstaller_path(uninstall_cmd: str) -> str:
    """Pfad der Uninstaller-Datei am Anfang des Befehls, sonst ''.

    Nur echte Pfade (mit Backslash, Endung exe/cmd/bat) — 'msiexec /x …' oder
    reine Parameter laufen ohne Datei-Pruefung wie bisher.
    """
    m = _UNINSTALLER_RE.match(uninstall_cmd or "")
    if not m:
        return ""
    path = m.group(1) or m.group(2)
    if "\\" not in path or not re.search(r"(?i)\.(exe|cmd|bat)$", path):
        return ""
    return path


# ── Winget Dispatch ───────────────────────────────────────────────────────────

# winget PackageIdentifier ist konservativ alphanumerisch + Punkt + Bindestrich.
# Defense-in-depth: keine Quotes, kein Whitespace, keine Shell-Metas
_WINGET_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-+]{0,199}$")


def _check_winget_id(wid: str) -> str:
    if not _WINGET_ID_RE.fullmatch(wid):
        raise HTTPException(
            status_code=400, detail=f"Ungültige winget-PackageIdentifier: {wid!r}"
        )
    return wid


# NOTE: _PS_FIND_WINGET is duplicated in winget_scanner.py. If you change the
# Find-WingetExe / Ensure-VCLibsInPath logic, update both copies.
_PS_FIND_WINGET = r"""
function Ensure-VCLibsInPath {
    # winget.exe braucht VCLibs DLLs (MSVCP140.dll, VCRUNTIME140.dll).
    # Unter SYSTEM sind diese oft nicht im PATH obwohl das AppX-Paket
    # installiert ist. Einmalig zur Machine PATH hinzufuegen.
    $vcDir = Get-ChildItem 'C:\Program Files\WindowsApps\Microsoft.VCLibs.140.00.UWPDesktop_*_x64__*' `
        -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1
    if (-not $vcDir) { return }
    if ($env:PATH -like "*$($vcDir.FullName)*") { return }
    $mp = [Environment]::GetEnvironmentVariable('PATH', 'Machine')
    if ($mp -notlike "*$($vcDir.FullName)*") {
        [Environment]::SetEnvironmentVariable('PATH', "$mp;$($vcDir.FullName)", 'Machine')
    }
    $env:PATH = "$env:PATH;$($vcDir.FullName)"
}
function Find-WingetExe {
    # Feste Orte zuerst, PATH zuletzt: Das Ergebnis laeuft als SYSTEM, ein
    # PATH-Treffer koennte aus einem fuer Benutzer beschreibbaren Ordner im
    # Maschinen-PATH stammen (winget.bat/.exe untergeschoben).
    $base = 'C:\Program Files\WindowsApps'
    if (Test-Path -LiteralPath $base) {
        $dirs = Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue `
            | Where-Object { $_.Name -like 'Microsoft.DesktopAppInstaller_*_x64__*' } `
            | Sort-Object { try { [version](($_.Name -split '_')[1]) } catch { [version]'0.0' } } -Descending
        foreach ($d in $dirs) {
            $exe = Join-Path $d.FullName 'winget.exe'
            if (Test-Path -LiteralPath $exe) {
                Ensure-VCLibsInPath
                if ($env:PATH -notlike "*$($d.FullName)*") {
                    $mp2 = [Environment]::GetEnvironmentVariable('PATH', 'Machine')
                    if ($mp2 -notlike "*$($d.FullName)*") {
                        [Environment]::SetEnvironmentVariable('PATH', "$mp2;$($d.FullName)", 'Machine')
                    }
                    $env:PATH = "$env:PATH;$($d.FullName)"
                }
                return $exe
            }
        }
    }
    # App-Alias (...\AppData\Local\Microsoft\WindowsApps\winget.exe) nur aus dem
    # eigenen Profil (Benutzerkontext; SYSTEM darf WindowsApps lesen, ein
    # Benutzer nicht): Steht der Alias-Ordner eines anderen Benutzers im
    # Maschinen-PATH, laesst er sich unter SYSTEM nicht starten.
    $own = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe' } else { '' }
    if ($own -and (Test-Path -LiteralPath $own)) { return $own }
    $cmd = Get-Command winget.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source -notmatch '\\AppData\\Local\\Microsoft\\WindowsApps\\') {
        return $cmd.Source
    }
    return $null
}
"""


# Whitelist erlaubter winget-Extra-Flags fuer install_args (Per-Paket-Override).
# Schliesst alles aus was Shell-Injection oder unsichere Flags ermoeglichen
# koennte. Erweitern wenn echter Bedarf da ist.
# Eine winget-Locale fuer --locale (BCP 47: „en-US", „de-DE", „en")
_WINGET_LOCALE_RE = re.compile(r"[a-z]{2,3}(-[A-Za-z0-9]{2,8}){0,2}")

_WINGET_EXTRA_FLAGS_ALLOWED = {
    "--skip-dependencies",
    "--ignore-security-hash",
    "--include-pinned",
    "--include-unknown",
    "--allow-reboot",
    "--no-upgrade",
}


def _sanitize_winget_extra_args(raw: str) -> str:
    """Filtert install_args fuer winget gegen Whitelist. Gibt nur die
    erlaubten Flags zurueck, einzeln durch Space getrennt."""
    if not raw:
        return ""
    out = []
    for tok in raw.split():
        if tok in _WINGET_EXTRA_FLAGS_ALLOWED:
            out.append(tok)
        else:
            logger.warning("winget extra-arg blocked (not whitelisted): %r", tok)
    return " ".join(out)


_PROCESS_NAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,80}$")


async def _build_plugin_install_command(pkg: dict, agent_id: str) -> str:
    """Baut den PowerShell-Wrapper fuer Plugin-Install.

    Plugin-Pakete (Notepad++/KeePass/...) bestehen aus einer einzelnen
    Datei (.dll, .zip, .plgx) die in den Plugin-Ordner der Host-Anwendung
    kopiert wird. Die host-spezifischen PowerShell-Snippets liegen in
    plugin_hosts.PLUGIN_HOSTS — wir injizieren resolve_root + install
    in den gemeinsamen Wrapper.

    Soft-Error 9030 = Host-Anwendung fehlt → User-Toast
    'Notepad++ fehlt — bitte zuerst installieren'.
    """
    host_id = pkg.get("plugin_host") or ""
    plugin_folder = pkg.get("plugin_folder") or ""
    host = plugin_hosts.get_host(host_id)
    if not host:
        raise HTTPException(status_code=500, detail=f"Unbekannter Plugin-Host: {host_id!r}")
    if not plugin_folder:
        raise HTTPException(status_code=500, detail="Plugin ohne plugin_folder")
    if not _PLUGIN_FOLDER_RE.fullmatch(plugin_folder):
        raise HTTPException(status_code=500, detail="Plugin-Folder enthaelt unzulaessige Zeichen")

    sha = pkg.get("sha256")
    filename = pkg.get("filename") or ""
    ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
    if ext not in host.accepted_ext:
        raise HTTPException(
            status_code=500,
            detail=f"Plugin-Datei {filename!r} passt nicht zu Host {host.label} ({host.accepted_ext})",
        )
    if not sha or not re.fullmatch(r"[0-9a-fA-F]{64}", sha):
        raise HTTPException(status_code=500, detail="Plugin ohne gueltige sha256")

    token = create_download_token(sha, agent_id)
    base_url = await _public_proxy_url()
    download_url = f"{base_url}/api/v1/file/{sha}?token={token}"
    url_quoted = _ps_quote(download_url)

    nonce = _secrets.token_hex(4)
    process_csv = plugin_hosts.host_process_csv(host)
    process_check_block = _build_process_check_block(process_csv) if process_csv else ""

    # plugin_folder + host.label landen in PowerShell single-quoted literals.
    # Defense-in-depth: jedes ' verdoppeln, sonst Syntax-Break / Injection.
    pf_quoted = "'" + _ps_quote(plugin_folder) + "'"
    label_safe = _ps_quote(host.label)

    # Plugin-Datei wird mit ihrer Original-Endung gespeichert damit der
    # host-Snippet ($downloadPath -like '*.zip') korrekt switched.
    # Explicit exit 0 am Ende → $LASTEXITCODE deterministisch.
    return "\n".join([
        "$ErrorActionPreference = 'Continue'",
        process_check_block,
        host.ps_resolve_root,
        "if (-not $hostRoot) {",
        f"    _sfProgress 'SOFTSHELF_PLUGIN_HOST_MISSING:{label_safe}'",
        f"    _sfProgress 'Plugin-Host fehlt: {label_safe} ist nicht installiert. Bitte zuerst installieren.'",
        '    cmd /c "exit 9030"',
        "    return",
        "}",
        f"$pluginFolder = {pf_quoted}",
        f"$downloadPath = Join-Path $env:TEMP 'sf_plugin_{nonce}{ext}'",
        "_sfProgress 'Download laeuft...'",
        f"_sfDownload '{url_quoted}' $downloadPath",
        f"_sfVerify $downloadPath '{sha.upper()}'",
        "_sfProgress 'Download abgeschlossen, installiere Plugin...'",
        host.ps_install,
        "Remove-Item $downloadPath -Force -ErrorAction SilentlyContinue",
        f"_sfProgress 'Plugin {label_safe} -> $pluginFolder installiert.'",
        'cmd /c "exit 0"',
        "",
    ])


def _build_plugin_uninstall_command(pkg: dict) -> str:
    """Baut PowerShell-Wrapper fuer Plugin-Uninstall — entfernt nur den
    Plugin-Ordner/-Datei, kein Download noetig."""
    host_id = pkg.get("plugin_host") or ""
    plugin_folder = pkg.get("plugin_folder") or ""
    host = plugin_hosts.get_host(host_id)
    if not host:
        raise HTTPException(status_code=500, detail=f"Unbekannter Plugin-Host: {host_id!r}")
    if not plugin_folder or not _PLUGIN_FOLDER_RE.fullmatch(plugin_folder):
        raise HTTPException(status_code=500, detail="Plugin ohne gueltigen plugin_folder")
    pf_quoted = "'" + _ps_quote(plugin_folder) + "'"
    label_safe = _ps_quote(host.label)
    process_csv = plugin_hosts.host_process_csv(host)
    process_check_block = _build_process_check_block(process_csv) if process_csv else ""
    return "\n".join([
        "$ErrorActionPreference = 'Continue'",
        process_check_block,
        host.ps_resolve_root,
        "if (-not $hostRoot) {",
        f"    _sfProgress 'SOFTSHELF_PLUGIN_HOST_MISSING:{label_safe}'",
        f"    _sfProgress 'Plugin-Host fehlt: {label_safe}.'",
        '    cmd /c "exit 9030"',
        "    return",
        "}",
        f"$pluginFolder = {pf_quoted}",
        host.ps_uninstall,
        f"_sfProgress 'Plugin {label_safe} -> $pluginFolder entfernt.'",
        'cmd /c "exit 0"',
        "",
    ])


# Plugin-Folder-Regex (gleicher Charset wie in routes/admin.py).
_PLUGIN_FOLDER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-+ ]{0,79}$")


def _build_process_check_block(process_check: str) -> str:
    """Baut PowerShell-Pre-Check Block: prueft ob bestimmte Prozesse laufen.
    Gibt leeren String zurueck wenn keine Prozessnamen gegeben sind.

    process_check = komma-separierte Liste von Prozessnamen (mit oder ohne .exe).
    Get-Process erwartet Namen ohne .exe — strippen wir hier ab.

    Bei Match: SOFTSHELF_PROCESS_RUNNING Marker + exit 9020 (custom soft-error code).
    """
    if not process_check or not process_check.strip():
        return ""
    raw_names = [n.strip() for n in process_check.replace(";", ",").split(",")]
    safe_names = []
    for n in raw_names:
        if not n:
            continue
        if n.lower().endswith(".exe"):
            n = n[:-4]
        if not _PROCESS_NAME_RE.fullmatch(n):
            logger.warning("process_check: invalid name skipped: %r", n)
            continue
        safe_names.append(n)
    if not safe_names:
        return ""
    # PowerShell Array-Literal — alle Namen einzeln quoten
    quoted = ",".join(f"'{n}'" for n in safe_names)
    return f"""
$processCheckNames = @({quoted})
$running = @(Get-Process -Name $processCheckNames -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name -Unique)
if ($running.Count -gt 0) {{
    _sfProgress ("SOFTSHELF_PROCESS_RUNNING:" + ($running -join ','))
    _sfProgress ("Anwendung laeuft noch und kann nicht aktualisiert werden: " + ($running -join ', '))
    cmd /c "exit 9020"
    return
}}
"""


# MS-Store-Pakete haben eine andere ID-Form: 12-Zeichen, beginnend mit '9'.
# Beispiel: 9NEXAMPLE001 (Contoso VPN). Werden via `--source msstore`
# installiert und sind ueberwiegend per-user-Apps (UWP/Appx).
_MSSTORE_ID_RE = re.compile(r"^9[A-Z0-9]{11}$")


def _is_msstore_id(winget_id: str) -> bool:
    return bool(_MSSTORE_ID_RE.fullmatch(winget_id or ""))


def _winget_run_as_user(winget_id: str, pkg: dict | None) -> bool:
    """User-Kontext fuer msstore-IDs und Pakete mit winget_scope 'user'.
    Per-user-Installer (z. B. Squirrel-Apps) landen unter SYSTEM sonst im
    SYSTEM-Profil und haengen dort an Verknuepfungen bzw. unsichtbaren Dialogen."""
    return _is_msstore_id(winget_id) or (pkg or {}).get("winget_scope") == "user"


# Zeitlimit fuer winget auf dem Client. Haengt winget laenger (typisch: Installer
# wartet unsichtbar unter SYSTEM auf ein offenes Programm des Benutzers), beendet
# der Client winget samt Unterprozessen, meldet woran es hing und gibt damit den
# systemweiten winget-Installations-Lock wieder frei. Pakete mit groesserem
# install_timeout bekommen den, gedeckelt unter dem Server-Watchdog.
_WINGET_TIMEOUT_DEFAULT_S = 45 * 60
_WINGET_TIMEOUT_EXIT = 9031
# winget liess sich nicht starten (Runner bekam keinen Exit-Code). Ohne den
# eigenen Code endete der Runner mit 0 und die Aktion galt als Erfolg.
_WINGET_START_FAILED_EXIT = 9032


async def _winget_timeout_s(pkg: dict | None) -> int:
    """Mind. 45 min bzw. das install_timeout des Pakets, aber immer 5 min unter
    action_running_timeout_min: der Client soll zuerst abbrechen, damit sein
    Ergebnis noch ankommt und der Watchdog den Slot nicht vorher freigibt."""
    from config import runtime_int
    watchdog_min = (await runtime_int("action_running_timeout_min")) or 60
    limit = max(int((pkg or {}).get("install_timeout") or 0), _WINGET_TIMEOUT_DEFAULT_S)
    return max(5 * 60, min(limit, (watchdog_min - 5) * 60))


def client_script_tag(job_id: str) -> str:
    """Dateiname des Skripts auf dem Client. Leitet sich aus der job_id ab,
    damit 'Beenden' im Admin-UI die Prozesse dieses Auftrags wiederfindet."""
    return f"sf_{job_id[:16]}.ps1"


# Ausgabe des Bootstraps, wenn das geladene Skript nicht zur Pruefsumme passt.
_BOOTSTRAP_HASH_FAIL = "Skript-Pruefsumme stimmt nicht, nicht ausgefuehrt"

# Laeuft das Skript als SYSTEM, landet alles, was es ablegt und startet
# (Installer, entpackte Archive, Setup.exe, Workflow-Skripte), in einem
# eigenen Ordner, den nur SYSTEM und Administratoren lesen/schreiben duerfen.
# Direkt in C:\Windows\Temp duerfen normale Benutzer Dateien anlegen: eine
# dort hinterlegte DLL (DLL-Suchreihenfolge: zuerst das EXE-Verzeichnis) oder
# eine vorab angelegte Skriptdatei mit bekanntem Namen liefe sonst als SYSTEM.
# TEMP/TMP zeigen danach auf den Ordner, damit auch Installer, die sich selbst
# nach %TEMP% entpacken, dort landen. Ordner aelter als 2 Tage werden beim
# naechsten Auftrag entfernt (nur eigene: Besitzer SYSTEM) — nicht am Ende des
# Auftrags, weil abgekoppelte Installer (Self-Extractor) noch laufen koennen.
_PS_SECURE_WORKDIR = r"""
$_sfWork = $null
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18') {
    $_sfTmpRoot = Join-Path $env:SystemRoot 'Temp'
    foreach ($_sfOld in @(Get-ChildItem -LiteralPath $_sfTmpRoot -Directory -Filter 'sf-job-*' -ErrorAction SilentlyContinue)) {
        try {
            if ($_sfOld.LastWriteTime -lt (Get-Date).AddDays(-2) -and
                (Get-Acl -LiteralPath $_sfOld.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-18') {
                [IO.Directory]::Delete($_sfOld.FullName, $true)
            }
        } catch {}
    }
    $_sfDs = New-Object Security.AccessControl.DirectorySecurity
    $_sfDs.SetAccessRuleProtection($true, $false)
    foreach ($_sfSid in @('S-1-5-18', 'S-1-5-32-544')) {
        $_sfDs.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier($_sfSid)), 'FullControl',
            'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $_sfWorkPath = Join-Path $_sfTmpRoot ('sf-job-' + [guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $_sfWorkPath) { throw 'Arbeitsordner existiert bereits' }
    $_sfWork = ([IO.Directory]::CreateDirectory($_sfWorkPath, $_sfDs)).FullName
    $env:TEMP = $_sfWork
    $env:TMP = $_sfWork
}
"""


_PS_KILL_JOB = r"""
$tag = '__TAG__'
$pkg = '__PKG__'
$all = @(Get-CimInstance Win32_Process)
function Kids($id) { $all | Where-Object { $_.ParentProcessId -eq $id } | ForEach-Object { Kids $_.ProcessId; $_ } }
function HasAncestor($p, $rx) {
    $cur = $p
    for ($i = 0; $i -lt 5 -and $cur; $i++) {
        if ($cur.CommandLine -and $cur.CommandLine -match $rx) { return $true }
        $ppid = $cur.ParentProcessId
        $cur = $all | Where-Object { $_.ProcessId -eq $ppid } | Select-Object -First 1
    }
    return $false
}
# Nur Prozesse, die das Skript per -File ausfuehren (so startet es das Bootstrap),
# und nie dieser Befehl selbst: dessen Befehlszeile enthaelt die Kennung ebenfalls.
$rxTag = '-File\s+"?[^"]*' + [regex]::Escape($tag)
$roots = @($all | Where-Object { $_.ProcessId -ne $PID -and $_.Name -match '^powershell' -and $_.CommandLine -match $rxTag })
if ($roots.Count -eq 0 -and $pkg) {
    # Altauftraege von vor der Kennung im Dateinamen (Skript sf_<8 Hex>.ps1): nur
    # deren winget mit derselben Paket-ID — nie neuere Auftraege, nie ein von Hand
    # gestarteter winget.
    $rx = "--id\s+'?" + [regex]::Escape($pkg) + "'?(\s|$)"
    $rxOld = '-File\s+"?[^"]*sf_[0-9a-f]{8}\.ps1'
    $roots = @($all | Where-Object { $_.Name -eq 'winget.exe' -and $_.CommandLine -match $rx -and (HasAncestor $_ $rxOld) })
}
$t = @(); foreach ($r in $roots) { $t += Kids $r.ProcessId; $t += $r }
# Skript- und Runner-Dateien merken: gestoppt raeumen sie sich nicht mehr selbst weg
$files = @($t | ForEach-Object { if ($_.CommandLine -match '-File\s+"?([^"]+?\\sfw?_[0-9a-f]+\.ps1)') { $Matches[1] } } | Select-Object -Unique)
$names = @(); foreach ($p in $t) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; $names += $p.Name } catch {} }
if ($files.Count) {
    Start-Sleep -Seconds 1
    foreach ($f in $files) { Remove-Item -LiteralPath $f, ($f + '.out') -Force -ErrorAction SilentlyContinue }
}
'SFKILLED:' + (($names | Select-Object -Unique) -join ',')
"""


async def kill_job_on_agent(agent_id: str, hostname: str, job_id: str,
                            pkg_type: str, package_name: str) -> tuple[list[str], bool]:
    """Stoppt per RMM die Prozesse eines Auftrags auf dem Rechner: das Skript
    (Dateiname aus der job_id) samt Unterprozessen, fuer Altauftraege deren
    winget mit derselben Paket-ID. -> (beendete Prozessnamen, Rechner erreichbar)"""
    import json as _json
    if not job_id or not agent_id or not re.fullmatch(r"[a-f0-9]{16,64}", job_id):
        return [], False
    pkg = package_name if pkg_type == "winget" else ""
    if pkg and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,127}", pkg):
        pkg = ""
    ps = _PS_KILL_JOB.replace("__TAG__", client_script_tag(job_id)).replace("__PKG__", pkg or "")
    try:
        raw = await asyncio.wait_for(get_rmm_client().run_command(agent_id, ps, timeout=45), 60)
    except Exception as e:  # noqa: BLE001
        logger.warning("Beenden auf %s nicht moeglich: %s", hostname, e)
        return [], False
    try:
        text = _json.loads(raw) if isinstance(raw, str) and raw.startswith('"') else (raw or "")
    except ValueError:
        text = raw or ""
    line = next((ln for ln in str(text).splitlines() if ln.startswith("SFKILLED:")), None)
    if line is None:
        return [], False
    return [n for n in line[len("SFKILLED:"):].strip().split(",") if n], True


async def run_pending_kills(agent_id: str) -> None:
    """Holt 'auf dem Rechner beenden' fuer von Hand beendete Auftraege nach, bei
    denen der Rechner damals nicht erreichbar war — vor dem naechsten Auftrag,
    damit der nicht in einen noch laufenden alten winget/MSI-Lock laeuft."""
    for r in await database.list_pending_kills(agent_id):
        killed, reachable = await kill_job_on_agent(
            agent_id, r["hostname"], r["job_id"], r["pkg_type"], r["package_name"])
        if not reachable:
            return
        note = ("Nachtraeglich auf dem Rechner beendet: " + ", ".join(killed) + ".") if killed \
            else "Beim naechsten Kontakt lief dazu nichts mehr."
        await database.clear_pending_kill(r["id"], note)
        logger.info("Beenden nachgeholt: action-log %s auf %s (%s)", r["id"], r["hostname"], note)


_PS_RUN_WINGET = r"""
function _sfProcTree($all, $id) {
    $all | Where-Object { $_.ParentProcessId -eq $id } | ForEach-Object { _sfProcTree $all $_.ProcessId; $_ }
}
function _sfWingetLines($file, $sent) {
    if (-not (Test-Path $file)) { return $sent }
    $lines = @(Get-Content -Path $file -Encoding UTF8 -ErrorAction SilentlyContinue)
    if ($lines.Count -le $sent) { return $sent }
    $bars = "[$([char]0x2588)$([char]0x2591)$([char]0x2592)$([char]0x2593)]"
    $new = @($lines[$sent..($lines.Count - 1)] | Where-Object { $_ -and $_ -notmatch '^[\s\-\\|/]*$' -and $_ -notmatch $bars })
    if ($new.Count -gt 0) { _sfProgress ($new -join "`n") | Out-Null }
    return $lines.Count
}
function _sfAppRunning($all, $appName, $skipIds) {
    # Laufende Programme aus dem Installationsordner der App, nur in Benutzer-
    # sitzungen (Session 0 = Dienste, die schliesst der Installer selbst).
    if (-not $appName) { return '' }
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        $e = Get-ItemProperty $k -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and $_.DisplayName.StartsWith($appName) -and $_.InstallLocation } |
            Select-Object -First 1
        if ($e) {
            $loc = $e.InstallLocation.TrimEnd('\') + '\'
            return (@($all | Where-Object {
                $_.SessionId -ne 0 -and $_.ExecutablePath -and $skipIds -notcontains $_.ProcessId -and
                $_.ExecutablePath.StartsWith($loc, [StringComparison]::OrdinalIgnoreCase)
            } | ForEach-Object { $_.Name } | Select-Object -Unique) -join ', ')
        }
    }
    return ''
}
function _sfRunWinget($runner, $exe, $outFile, $timeoutS, $appName) {
    $p = Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -PassThru -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        ('"' + $runner + '"'), ('"' + $exe + '"'), ('"' + $outFile + '"'))
    $null = $p.Handle  # ohne das ist ExitCode unter PS 5.1 nach dem Ende leer
    $deadline = (Get-Date).AddSeconds($timeoutS)
    $sent = 0
    while (-not $p.HasExited -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 5
        $sent = _sfWingetLines $outFile $sent
    }
    if (-not $p.HasExited) {
        $all = @(Get-CimInstance Win32_Process)
        $tree = @(_sfProcTree $all $p.Id)
        $hang = @($tree | Where-Object { $_.Name -notmatch '^(powershell|conhost|winget)\.exe$' } |
            ForEach-Object { $_.Name } | Select-Object -Unique) -join ', '
        $appRun = _sfAppRunning $all $appName @($tree | ForEach-Object { $_.ProcessId })
        foreach ($k in $tree) { Stop-Process -Id $k.ProcessId -Force -ErrorAction SilentlyContinue }
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        # Eine MSI-Transaktion im Windows-Installer-Dienst haengt nicht im Prozessbaum.
        # Bis zu 2 min warten, bis sie zurueckgerollt ist und den globalen MSI-Lock
        # freigibt, sonst laeuft der naechste Auftrag direkt hinein.
        $msiBusy = $false
        for ($i = 0; $i -lt 24; $i++) {
            $m = $null
            try { $msiBusy = [System.Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$m) } catch { $msiBusy = $false }
            if ($m) { $m.Dispose() }
            if (-not $msiBusy) { break }
            Start-Sleep -Seconds 5
        }
        $null = _sfWingetLines $outFile $sent
        $dur = if ($timeoutS -ge 120) { [string][int]($timeoutS / 60) + ' min' } else { [string]$timeoutS + ' s' }
        $msg = 'SOFTSHELF_WINGET_TIMEOUT: winget hat nach ' + $dur + ' nicht geantwortet und wurde beendet.'
        if ($hang) { $msg += ' Hing in: ' + $hang + '.' }
        if ($appRun) { $msg += ' Beim Benutzer laeuft noch: ' + $appRun + '.' }
        if ($msiBusy) { $msg += ' Windows Installer war danach noch beschaeftigt.' }
        _sfProgress $msg
        Remove-Item -Path $runner, $outFile -Force -ErrorAction SilentlyContinue
        $global:LASTEXITCODE = 9031
        return
    }
    $p.WaitForExit()
    $null = _sfWingetLines $outFile $sent
    $code = $p.ExitCode
    Remove-Item -Path $runner, $outFile -Force -ErrorAction SilentlyContinue
    # Abgebrochen / Programm oder Datei in Benutzung: meist ist die App offen
    # (z. B. VS Code: Inno-Setup bricht bei gesperrten Dateien still ab).
    if (@(-1978334964, -1978334975, -1978334973, -1978334959) -contains $code) {
        $appRun = _sfAppRunning @(Get-CimInstance Win32_Process) $appName @()
        if ($appRun) { _sfProgress ('Beim Benutzer laeuft noch: ' + $appRun + '.') }
    }
    $global:LASTEXITCODE = $code
}
"""


def _winget_uninstall_context(winget_id: str, display_name: str) -> tuple[list[str], list[str]]:
    """Fremde Namen mit gleichem Praefix + App-Paket-Familien aus dem lokalen
    winget-Katalog (siehe winget_catalog.uninstall_context)."""
    try:
        import winget_catalog as _wc
        return _wc.uninstall_context(winget_id, display_name or "")
    except Exception:
        logger.exception("winget uninstall context failed for %s", winget_id)
        return [], []


def _build_winget_command(
    action: str,
    winget_id: str,
    version: str | None = None,
    include_scope_machine: bool = True,
    extra_args: str = "",
    process_check: str = "",
    display_name: str = "",
    uninstall_override: str = "",
    force: bool = False,
    timeout_s: int = _WINGET_TIMEOUT_DEFAULT_S,
    locale: str | None = None,
) -> str:
    """
    Baut den PowerShell-Wrapper für winget install/upgrade/uninstall.

    `locale` (nur install/upgrade) haengt `--locale <locale>` an: winget haelt
    beim Upgrade die Sprache der installierten Version als Anforderung fest
    (MSI-Language, z. B. 1031); bietet das Manifest nur en-US an, ist das
    Update sonst „nicht anwendbar" (Parallels Client 21.2 → 22.0).

    winget laeuft in einem eigenen PowerShell-Prozess mit Zeitlimit (timeout_s,
    siehe _sfRunWinget). Die Ausgabe kommt dabei laufend als Progress.
    Akzeptierte action-Werte: 'install', 'upgrade', 'uninstall'.

    `include_scope_machine=True` (Default) haengt `--scope machine` an —
    passt fuer machine-wide Installer. Bei per-user-only Paketen
    (LastPass, Bitwarden, Firefox-per-user) fuehrt das zum „No applicable
    installer found" Fehler. Layer-2 Fallback-Pfad setzt das dann auf
    False und laesst winget den Installer selbst picken, zusammen mit
    run_as_user=True damit der User-Kontext greift.

    Tactical run_command läuft als SYSTEM, der user-shim winget.exe ist
    nicht im PATH. Wir resolven die Binary aus C:\Program Files\WindowsApps.

    winget Exit-Codes die wir als Erfolg werten:
      0           → ok
      -1978335212 → nicht installiert (upgrade/uninstall; bei install Fehler)
      -1978335189 → kein Upgrade verfügbar
    """
    if action not in ("install", "upgrade", "uninstall"):
        raise ValueError(f"unsupported winget action: {action}")
    _check_winget_id(winget_id)
    safe_id = winget_id  # Regex-validiert, kein extra Escape nötig
    is_msstore = _is_msstore_id(winget_id)
    source_name = "msstore" if is_msstore else "winget"
    # Aus dem lokalen Katalog: Namen anderer Programme, die mit dem
    # display_name beginnen ("Contoso Studio" bei "Contoso") — die zaehlen in den
    # Softwarelisten-Pruefungen nicht zum Paket. Dazu die App-Paket-Familien
    # (MSIX), unter denen winget das Paket installiert.
    arp_other: list[str] = []
    appx_pfns: list[str] = []
    if not is_msstore and (display_name or action == "uninstall"):
        arp_other, appx_pfns = _winget_uninstall_context(winget_id, display_name)
    arp_other_ps = ", ".join("'" + _ps_quote(n[:120]) + "'" for n in arp_other)
    version_arg = ""
    if version and action in ("install", "upgrade"):
        # Defense-in-depth: Version nur alphanumerisch + Punkt + Bindestrich
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._\-]{0,49}", version):
            raise HTTPException(status_code=400, detail="Ungültige winget-Version")
        version_arg = f"--version '{version}' "
    locale_arg = ""
    if locale and action in ("install", "upgrade"):
        if not _WINGET_LOCALE_RE.fullmatch(locale):
            raise HTTPException(status_code=400, detail="Ungültige winget-Locale")
        locale_arg = f"--locale '{locale}' "
    safe_extra = _sanitize_winget_extra_args(extra_args)
    if action == "uninstall":
        # --force erlaubt uninstall auch bei fehlender ARP-UninstallString
        # (z. B. Store-Apps), --accept-source-agreements für frische Sources.
        winget_args = (
            f"uninstall --id '{safe_id}' --silent --force "
            f"--accept-source-agreements --disable-interactivity -h"
        )
        if safe_extra:
            winget_args = f"{winget_args} {safe_extra}"
    else:
        # msstore-Pakete sind ueberwiegend per-user und kennen kein
        # --scope machine. Wir lassen den scope-Flag dort weg.
        if is_msstore:
            scope_arg = ""
        else:
            scope_arg = "--scope machine " if include_scope_machine else ""
        # --force = Reinstall ueber bestehende Installation (winget brichts
        # sonst mit exit -1978335212 „already installed" ab). Wird vom
        # Reinstall-Button im Admin-UI gesetzt.
        force_arg = "--force " if force else ""
        winget_args = (
            f"{action} --id '{safe_id}' --source {source_name} {scope_arg}--silent "
            f"--accept-package-agreements --accept-source-agreements "
            f"--disable-interactivity -h {force_arg}"
            f"{version_arg}{locale_arg}{safe_extra}"
        ).strip()

    # Selbe Marker-Strategie wie beim choco-Wrapper: wir exitieren IMMER
    # mit 0 und kodieren den echten winget-ExitCode in einer
    # ===SOFTSHELF_EXIT=== Marker-Zeile am Ende. Damit landet der gesamte
    # winget-stdout (inkl. Soft-Error-Texten wie „install technology is
    # different" oder „No available upgrade found") garantiert bei uns,
    # statt von einem PowerShell Write-Error-Record überdeckt zu werden.
    # Process-Check nur fuer install/upgrade — bei uninstall ist es teilweise
    # erwartet dass die App noch laeuft (Cleanup-Use-Case).
    process_check_block = ""
    if action in ("install", "upgrade") and process_check:
        process_check_block = _build_process_check_block(process_check)

    # winget uninstall verlaesst sich bei NSIS-Uninstallern (z.B. Firefox-
    # helper.exe) darauf dass der vendor-default Silent-Switch greift —
    # tut er unter SYSTEM ohne Desktop oft nicht: helper.exe exitet 0 ohne
    # was zu tun, winget meldet success, ARP-Eintrag bleibt. Fallback:
    # nach winget-Lauf ARP nach display_name absuchen, UninstallString
    # parsen, mit korrektem Silent-Switch direkt ausfuehren.
    uninstall_fallback_block = ""
    if action == "uninstall" and display_name:
        # PS-Single-Quote-Escape: ' -> ''. Laenge clampen damit injizierter
        # PS-Code nicht aus dem String ausbricht.
        safe_dn = _ps_quote(display_name[:120])
        uninstall_fallback_block = f"""
# ARP-Fallback fuer NSIS/MSI-Uninstaller die winget unter SYSTEM nicht
# silent durchbekommt.
$dn = '{safe_dn}'
$sfArpFallbackRan = $false
# HKCU ist unter SYSTEM das Profil des SYSTEM-Kontos: dort registrieren sich
# Burn-Bundles (Python) und per-user Installer, die unter SYSTEM liefen.
$arpKeys = @(
    'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
    'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
    'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
)
# Nur der Name selbst oder Name + Version/Architektur-Zusatz, z. B.
# "Mozilla Firefox (x64 de)" oder "7-Zip 24.08" — nicht jedes Programm mit
# gleichem Praefix ("Java" darf "JavaFX SDK" nicht deinstallieren). Endet der
# Name auf eine Ziffer, gilt auch eine Versions-Fortsetzung ("Python 3.9" →
# "Python 3.9.13 (64-bit)").
$dnVer = if ($dn -match '\\d$') {{ '|\\.\\d' }} else {{ '' }}
$dnRx = '^' + [regex]::Escape($dn) + '(\\s*[\\(\\[]|\\s+v?\\d|\\s+(x64|x86|64-bit|32-bit)\\b|\\s*$' + $dnVer + ')'
$remaining = @()
foreach ($k in $arpKeys) {{
    # SystemComponent=1: versteckte Teil-Pakete eines Bundles (Python Core
    # Interpreter, pip …) — die raeumt der Uninstaller des Bundles mit ab.
    Get-ItemProperty $k -ErrorAction SilentlyContinue |
        Where-Object {{ $_.DisplayName -and ($_.DisplayName -match $dnRx) -and $_.SystemComponent -ne 1 -and (_sfOwnArp $_.DisplayName $dn) }} |
        ForEach-Object {{ $remaining += $_ }}
}}
if ($remaining.Count -gt 0) {{
    _sfProgress "ARP-Fallback: $($remaining.Count) Eintrag(e) noch vorhanden, manueller Uninstall..."
    foreach ($r in $remaining) {{
        $cmd = if ($r.QuietUninstallString) {{ $r.QuietUninstallString }} else {{ $r.UninstallString }}
        if (-not $cmd) {{ continue }}
        $isMsi = $cmd -match 'MsiExec(\\.exe)?\\s+/[IX]'
        $isInno = $cmd -match 'unins\\d+\\.exe'
        # Burn-Bundle (WiX, z. B. Python): Setup-Kopie im Package Cache mit /uninstall
        $isBurn = $cmd -match '(?i)Package Cache.+\\.exe"?\\s+/uninstall'
        if (-not $r.QuietUninstallString) {{
            if ($isMsi) {{
                $cmd = ($cmd -replace '/I\\{{', '/X{{') + ' /quiet /norestart'
            }} elseif ($isBurn) {{
                $cmd = $cmd + ' /quiet /norestart'
            }} elseif ($isInno) {{
                $cmd = $cmd + ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
            }} else {{
                # NSIS-Default: /S (case-sensitive)
                $cmd = $cmd + ' /S'
            }}
        }}
        _sfProgress "ARP exec: $($r.DisplayName) -> $cmd"
        $arpExit = $null
        try {{
            # UninstallString-Parser. Drei Faelle:
            #  1) Quoted: "C:\Path with space\app.exe" /args
            #  2) Unquoted mit .exe im Pfad: C:\Path with space\app.exe /args
            #     → klassisch bei NSIS (Firefox helper.exe, IntelliJ Uninstall.exe).
            #     `\S+` aus der naiven Variante haette nur bis zum ersten
            #     Space gegriffen ("C:\Program") und Start-Process haette
            #     „Datei nicht gefunden" geworfen. Greedy-non-greedy bis zur
            #     ersten .exe deckt Pfade mit Leerzeichen sauber ab.
            #  3) Fallback ohne .exe: alles bis zum ersten Space als Pfad.
            if ($cmd -match '^"([^"]+)"\\s*(.*)$') {{
                $exe = $Matches[1]; $argStr = $Matches[2].Trim()
            }} elseif ($cmd -match '(?i)^(.+?\\.exe)\\s*(.*)$') {{
                $exe = $Matches[1]; $argStr = $Matches[2].Trim()
            }} elseif ($cmd -match '^(\\S+)\\s*(.*)$') {{
                $exe = $Matches[1]; $argStr = $Matches[2].Trim()
            }} else {{
                $exe = $cmd; $argStr = ''
            }}
            # 32-Bit-Setups, die unter SYSTEM liefen, tragen den Pfad unter
            # System32\\config\\systemprofile ein, die Datei liegt durch die
            # WOW64-Umleitung aber unter SysWOW64. winget (64 Bit) findet sie
            # deshalb nicht („0x800401f5 Application not found").
            if (-not (Test-Path -LiteralPath $exe) -and $exe -match '(?i)\\\\system32\\\\config\\\\systemprofile\\\\') {{
                $wowExe = $exe -replace '(?i)\\\\system32\\\\config\\\\systemprofile\\\\', '\\SysWOW64\\config\\systemprofile\\'
                if (Test-Path -LiteralPath $wowExe) {{
                    _sfProgress "Uninstaller liegt im 32-Bit-Profil des SYSTEM-Kontos: $wowExe"
                    $exe = $wowExe
                }}
            }}
            if ($argStr) {{
                $p = Start-Process -FilePath $exe -ArgumentList $argStr -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
            }} else {{
                $p = Start-Process -FilePath $exe -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
            }}
            $arpExit = $p.ExitCode
            $sfArpFallbackRan = $true
            _sfProgress "ARP exit: $arpExit"
        }} catch {{
            _sfProgress "ARP Uninstaller-Fehler: $_"
        }}
        # MSI-Exit 1612 = ERROR_INSTALL_SOURCE_ABSENT. Windows-Installer braucht
        # die originale MSI, hat sie aber nicht mehr im Cache (TeamViewer
        # raeumt nach Updates auf). Fallback: vendor uninstall.exe via ARP
        # InstallLocation, oder Package-Cache-MSI von ProgramData.
        if ($arpExit -eq 1612 -and $isMsi) {{
            _sfProgress "MSI-Source fehlt (1612), versuche Vendor-Uninstaller..."
            $vendorExe = $null
            if ($r.InstallLocation -and (Test-Path $r.InstallLocation)) {{
                foreach ($cand in 'uninstall.exe','Uninstall.exe','unins000.exe') {{
                    $full = Join-Path $r.InstallLocation $cand
                    if (Test-Path $full) {{ $vendorExe = $full; break }}
                }}
            }}
            if ($vendorExe) {{
                $vendorArgs = if ($vendorExe -match 'unins\\d+\\.exe$') {{ '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' }} else {{ '/S' }}
                _sfProgress "Vendor exec: $vendorExe $($vendorArgs -join ' ')"
                try {{
                    $vp = Start-Process -FilePath $vendorExe -ArgumentList $vendorArgs -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
                    _sfProgress "Vendor exit: $($vp.ExitCode)"
                }} catch {{
                    _sfProgress "Vendor-Uninstaller-Fehler: $_"
                }}
            }} else {{
                # Package-Cache-Rescue: C:\ProgramData\Package Cache\{{guid}}\*.msi
                $pc = $r.PSChildName
                $cacheDir = Join-Path "$env:ProgramData\Package Cache" $pc
                if (Test-Path $cacheDir) {{
                    $msiFile = Get-ChildItem $cacheDir -Filter '*.msi' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                    if ($msiFile) {{
                        _sfProgress "Package-Cache-MSI: $($msiFile.FullName)"
                        try {{
                            $cp = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/x',('"' + $msiFile.FullName + '"'),'/quiet','/norestart' -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
                            _sfProgress "Cache-MSI exit: $($cp.ExitCode)"
                        }} catch {{
                            _sfProgress "Cache-MSI-Fehler: $_"
                        }}
                    }} else {{
                        _sfProgress "Kein Vendor-Uninstaller, kein Package-Cache-MSI gefunden"
                    }}
                }} else {{
                    _sfProgress "Kein Vendor-Uninstaller in InstallLocation, kein Package-Cache"
                }}
            }}
        }}
    }}
    Start-Sleep -Seconds 2
}}
"""

    # Final Uninstall-Override: admin-konfigurierter PowerShell-Befehl, der
    # nur dann feuert, wenn nach winget + ARP-Fallback noch ARP-Eintraege
    # zum display_name uebrig sind. Typischer Use-Case: TeamViewer
    # (vendor-uninstall.exe /S) oder andere MSI-Reste die weder winget
    # noch ARP-Fallback raeumen koennen. Override-String wird als-ist
    # in PowerShell evaluiert; Admin hat ihn bewusst gesetzt.
    uninstall_override_block = ""
    if action == "uninstall" and display_name and uninstall_override:
        safe_dn2 = _ps_quote(display_name[:120])
        safe_override = _ps_quote(uninstall_override[:500])
        uninstall_override_block = f"""
$dnOv = '{safe_dn2}'
$stillThere = $false
foreach ($k in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {{
    if (Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object {{ _sfOwnArp $_.DisplayName $dnOv }}) {{
        $stillThere = $true; break
    }}
}}
if ($stillThere) {{
    _sfProgress "Uninstall-Override aktiv (winget+ARP haben nicht aufgeraeumt)..."
    try {{
        $ovOut = (Invoke-Expression '{safe_override}' 2>&1) -join "`n"
        _sfProgress ("Override stdout: " + $ovOut)
        _sfProgress ("Override exit: $LASTEXITCODE")
    }} catch {{
        _sfProgress ("Override-Fehler: " + $_)
    }}
    Start-Sleep -Seconds 2
    $afterCount = 0
    foreach ($k in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {{
        $afterCount += @(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object {{ _sfOwnArp $_.DisplayName $dnOv }}).Count
    }}
    _sfProgress ("ARP nach Override: $afterCount Eintraege uebrig")
}}
"""

    # Finaler ARP-Recheck NUR fuer uninstall: wenn nach winget + ARP-Fallback
    # + Override-Block noch ein ARP-Eintrag zum display_name uebrig ist, war
    # der Uninstall nicht erfolgreich — winget hat ggf. nur false-success
    # gemeldet (NSIS unter SYSTEM ohne durchgereichten /S Switch, klassischer
    # Firefox/IntelliJ-Case). Mit non-zero exit verhindern wir dass die
    # action_log als success geloggt wird, obwohl die Software noch da ist.
    # App-Pakete (MSIX): winget unter SYSTEM entfernt sie nicht beim Benutzer
    # — ein per-user registriertes Paket bleibt installiert,
    # winget meldet trotzdem „Successfully uninstalled". Deshalb nach winget
    # die Vorinstallation fuer neue Benutzer aufheben und das Paket bei allen
    # Benutzern entfernen. Die Softwareliste (ARP) sieht MSIX nicht, die
    # Nachpruefung zaehlt deshalb die verbliebenen Registrierungen mit.
    appx_block = ""
    if action == "uninstall" and appx_pfns:
        pfn_ps = ", ".join("'" + p + "'" for p in appx_pfns)  # Regex-validiert
        appx_block = f"""
$sfPfns = @({pfn_ps})
function _sfAppxOwn {{
    @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {{ $sfPfns -contains $_.PackageFamilyName }})
}}
function _sfAppxUsers($p) {{
    @($p.PackageUserInformation | Where-Object {{ [string]$_.InstallState -eq 'Installed' }} | ForEach-Object {{ [string]$_.UserSecurityId.Username }})
}}
function _sfProvOwn {{
    @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {{ $sfPfns -contains ($_.DisplayName + '_' + $_.PublisherId) }})
}}
foreach ($pp in (_sfProvOwn)) {{
    try {{
        Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null
        _sfProgress "App-Paket: Vorinstallation fuer neue Benutzer entfernt ($($pp.PackageName))"
        $sfAppxRemoved = $true
    }} catch {{
        _sfProgress "App-Paket: Vorinstallation nicht entfernt ($($pp.PackageName)): $($_.Exception.Message)"
    }}
}}
foreach ($ap in (_sfAppxOwn)) {{
    $u = _sfAppxUsers $ap
    try {{
        Remove-AppxPackage -Package $ap.PackageFullName -AllUsers -ErrorAction Stop
        _sfProgress ("App-Paket entfernt: " + $ap.PackageFullName + $(if ($u.Count) {{ ' (' + ($u -join ', ') + ')' }} else {{ '' }}))
        $sfAppxRemoved = $true
    }} catch {{
        # Nur vorbereitete (staged) Pakete ohne Benutzer: kein Fehlerfall
        if ($u.Count) {{ _sfProgress "App-Paket nicht entfernt: $($ap.PackageFullName): $($_.Exception.Message)" }}
    }}
}}
if ($sfAppxRemoved) {{ Start-Sleep -Seconds 2 }}
foreach ($ap in (_sfAppxOwn)) {{
    $u = _sfAppxUsers $ap
    if ($u.Count) {{ $sfAppxLeft += ($ap.PackageFullName + ' (' + ($u -join ', ') + ')') }}
    # Laeuft die App beim Benutzer noch, steht sie auf "pending removal" und
    # verschwindet, sobald sie beendet wird (spaetestens bei der Abmeldung).
    $pend = @($ap.PackageUserInformation | Where-Object {{ [string]$_.InstallState -match '(?i)pending\\s*removal' }} | ForEach-Object {{ [string]$_.UserSecurityId.Username }})
    if ($pend.Count) {{ _sfProgress ('App-Paket wird entfernt, sobald die App beendet ist: ' + ($pend -join ', ')) }}
}}
foreach ($pp in (_sfProvOwn)) {{ $sfAppxLeft += ($pp.PackageName + ' (vorinstalliert)') }}
"""

    final_uninstall_check = ""
    if action == "uninstall" and (display_name or appx_pfns):
        safe_dn3 = _ps_quote((display_name or "")[:120])
        final_uninstall_check = f"""
$dnFinal = '{safe_dn3}'
$restCount = 0
if ($dnFinal) {{
    foreach ($k in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {{
        $restCount += @(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object {{ _sfOwnArp $_.DisplayName $dnFinal }}).Count
    }}
}}
if ($restCount -gt 0) {{
    _sfProgress "FEHLER: Uninstall unvollstaendig, $restCount ARP-Eintrag(e) noch vorhanden (winget false-success?)"
    cmd /c "exit 1603"
}} elseif ($sfAppxLeft.Count -gt 0) {{
    _sfProgress ('FEHLER: App-Paket noch installiert: ' + ($sfAppxLeft -join ', '))
    cmd /c "exit 1603"
}} elseif (($sfArpFallbackRan -or $sfAppxRemoved) -and $sfWingetExit -ne 0) {{
    # winget scheiterte, ARP-Fallback bzw. App-Paket-Entfernung hat das
    # Programm aber entfernt
    if ($sfArpFallbackRan) {{
        _sfProgress "SOFTSHELF_REMOVED: ARP-Fallback hat das Programm entfernt (winget-Fehler $sfWingetExit uebergangen)"
    }} else {{
        _sfProgress "SOFTSHELF_REMOVED: App-Paket entfernt (winget-Fehler $sfWingetExit uebergangen)"
    }}
    cmd /c "exit 0"
}}
"""

    # winget findet kein installiertes Paket (-1978335212): steht das Programm
    # auch in keiner Softwareliste (HKLM, HKCU, geladene Benutzer-Hives), ist
    # es nicht (mehr) da — Ziel der Deinstallation erreicht, Erfolg statt
    # Fehler. Steht es noch irgendwo (z. B. per-user Install eines Benutzers),
    # bleibt es beim Fehler und der Server versucht es im Benutzerkontext.
    not_installed_block = ""
    if action == "uninstall" and display_name:
        safe_dn4 = _ps_quote(display_name[:120])
        not_installed_block = f"""
if ($sfWingetExit -eq {_WINGET_NO_INSTALLED_PACKAGE} -and -not $sfAppxRemoved -and $sfAppxLeft.Count -eq 0) {{
    $dnNi = '{safe_dn4}'
    $sfLeft = @()
    foreach ($k in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','Registry::HKEY_USERS\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {{
        $sfLeft += @(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object {{ _sfOwnArp $_.DisplayName $dnNi }})
    }}
    if ($sfLeft.Count -eq 0) {{
        _sfProgress 'SOFTSHELF_NOT_INSTALLED: Programm ist auf diesem Rechner nicht (mehr) installiert, nichts zu tun.'
        cmd /c "exit 0"
    }} else {{
        _sfProgress ('Noch in der Softwareliste: ' + (@($sfLeft | ForEach-Object {{ $_.DisplayName }} | Select-Object -Unique) -join ', '))
    }}
}}
"""

    # Install/Upgrade unter SYSTEM: landet ein Programm nur im Profil des
    # SYSTEM-Kontos (per-user Installer unter SYSTEM, ARP in dessen HKCU, ohne
    # Gegenstueck in HKLM), sieht es kein Benutzer — die Verknuepfungen zeigen
    # ins Leere, Upgrades mit --scope machine finden es nicht. Nicht still als
    # Erfolg durchgehen lassen. Python-Bundles registrieren sich zwar auch dort,
    # haben ihre Komponenten aber in HKLM und gelten deshalb als ok.
    system_profile_check = ""
    if action in ("install", "upgrade") and display_name and not is_msstore:
        safe_dn5 = _ps_quote(display_name[:120])
        system_profile_check = f"""
if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {{
    $dnSp = '{safe_dn5}'
    $spSys = @(Get-ItemProperty 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object {{ _sfOwnArp $_.DisplayName $dnSp }})
    if ($spSys.Count -gt 0) {{
        $spMachine = 0
        foreach ($k in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {{
            $spMachine += @(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object {{ _sfOwnArp $_.DisplayName $dnSp }}).Count
        }}
        if ($spMachine -eq 0) {{
            _sfProgress ('SOFTSHELF_SYSTEM_PROFILE: ' + (@($spSys | ForEach-Object {{ $_.DisplayName + ' ' + $_.DisplayVersion }}) -join ', ') + ' ist nur im Profil des SYSTEM-Kontos installiert')
            cmd /c "exit 1"
        }}
    }}
}}
"""

    safe_app = _ps_quote((display_name or "")[:120])
    return f"""$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
{_PS_FIND_WINGET}
{_PS_RUN_WINGET}
# Gehoert ein Eintrag der Softwareliste zu diesem Paket? Name beginnt mit dem
# display_name, ist aber nicht der Name eines anderen Programms mit gleichem
# Praefix ("Contoso Studio" bei "Contoso", Liste aus dem winget-Katalog).
$sfDnOther = @({arp_other_ps})
function _sfOwnArp([string]$n, [string]$dn) {{
    if (-not $n -or -not $dn -or -not $n.StartsWith($dn)) {{ return $false }}
    foreach ($x in $sfDnOther) {{ if ($n.StartsWith($x)) {{ return $false }} }}
    return $true
}}
$sfArpFallbackRan = $false
$sfAppxRemoved = $false
$sfAppxLeft = @()
$wingetExe = Find-WingetExe
if (-not $wingetExe) {{
    _sfProgress "winget ist nicht installiert (App Installer fehlt)"
    cmd /c "exit 9009"
}}
if ($wingetExe) {{
    {process_check_block}
    _sfProgress "Starte winget {winget_args.split()[0]}..."
    $sfwRunner = Join-Path $env:TEMP ('sfw_' + [guid]::NewGuid().ToString('N') + '.ps1')
    Set-Content -Path $sfwRunner -Encoding UTF8 -Value @'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$sfStartErr = ''
try {{
    & $args[0] {winget_args} 2>&1 | Out-File -FilePath $args[1] -Encoding utf8 -Width 4096
}} catch {{
    $sfE = $_.Exception
    $sfStartErr = if ($sfE.InnerException) {{ [string]$sfE.InnerException.Message }} else {{ [string]$sfE.Message }}
}}
if ($null -eq $LASTEXITCODE) {{
    ('SOFTSHELF_WINGET_START_FAILED: winget liess sich nicht starten (' + $args[0] + ') ' + $sfStartErr) |
        Out-File -FilePath $args[1] -Encoding utf8 -Width 4096 -Append
    exit {_WINGET_START_FAILED_EXIT}
}}
exit $LASTEXITCODE
'@
    _sfRunWinget $sfwRunner $wingetExe ($sfwRunner + '.out') {int(timeout_s)} '{safe_app}'
    $sfWingetExit = $LASTEXITCODE
    {system_profile_check}
    {appx_block}
    {uninstall_fallback_block}
    {uninstall_override_block}
    {final_uninstall_check}
    {not_installed_block}
}}
"""


# winget druckt für manche „kann nicht upgraden, aber ich exitte trotzdem mit
# nothing-to-upgrade-Code" Fälle eine Soft-Error-Message in stdout. Ohne
# diese Erkennung würden wir die Aktion als Erfolg werten, der nachgelagerte
# Re-Scan würde den unveränderten State zeigen, und der Admin sieht keinen
# Hinweis warum nichts passiert ist. Hier matchen wir bekannte Patterns und
# heben sie aus dem stdout in agent_scan_meta.last_action_error.

# Patterns die "ist eigentlich Erfolg, kein Fehler-Toast bitte" bedeuten.
# Werden VOR den Hard-Error-Patterns geprueft.
_WINGET_SUCCESS_HINTS: list[str] = [
    "no newer package versions are available",   # 1Password-Case: installiert, nichts zu tun
    "no installed package found matching input criteria for upgrade",  # gleicher Effekt
    "softshelf_not_installed:",  # Uninstall: Programm war nicht (mehr) da
    "softshelf_removed:",  # Uninstall: winget scheiterte, ARP-Fallback/App-Paket hat entfernt
]

# Patterns die als HARD ERROR gewertet werden (auch bei "Erfolgs"-ExitCode).
_WINGET_SOFT_ERROR_PATTERNS: list[tuple[str, str]] = [
    (
        "softshelf_process_running:",
        "Anwendung laeuft noch. Bitte alle Fenster schliessen und nochmal versuchen.",
    ),
    (
        "softshelf_plugin_host_missing:",
        "Plugin-Host fehlt — bitte zuerst die Host-Anwendung installieren (Notepad++/KeePass/...).",
    ),
    (
        "install technology is different",
        "winget kann nicht in-place upgraden — die neue Version verwendet "
        "eine andere Installer-Technologie als die installierte. Vorher "
        "deinstallieren oder ein anderes Update-Verfahren nutzen.",
    ),
    (
        "does not apply to your system or requirements",
        "Eine neuere Version existiert im winget-Catalog, passt aber nicht "
        "zu diesem System (Architektur, Windows-Version oder Dependencies). "
        "Paket aus dem Profil entfernen oder eine andere Version pinnen.",
    ),
    (
        "no applicable installer found",
        "winget hat keinen passenden Installer fuer dieses System gefunden. "
        "Bei --scope machine: das Paket ist nur per-user installierbar — "
        "winget_scope auf 'auto' oder 'user' aendern.",
    ),
    (
        "no installed package found matching input criteria",
        "winget findet das Paket nicht als installiert (vermutlich per-user "
        "Install den SYSTEM nicht sieht).",
    ),
    (
        "no uninstall information found",
        "winget hat keine Uninstall-Information gefunden — typisch bei "
        "per-user oder Microsoft-Store-Apps die SYSTEM nicht entfernen kann.",
    ),
    (
        "you must accept the license agreements",
        "MS-Store-Paket: License-Agreement nicht akzeptiert. Sollte mit "
        "--accept-package-agreements eigentlich passieren — moeglicherweise "
        "kennt der Agent die msstore-Source noch nicht (winget source reset & update).",
    ),
    (
        "no application is installed matching",
        "MS-Store-Paket nicht gefunden — entweder ID falsch oder die App ist "
        "in dieser Region nicht verfuegbar.",
    ),
]


_PLUGIN_SOFT_ERROR_PATTERNS: list[tuple[str, str]] = [
    (
        "softshelf_process_running:",
        "Anwendung laeuft noch — bitte schliessen und nochmal versuchen.",
    ),
    (
        "softshelf_plugin_host_missing:",
        "Plugin-Host fehlt — bitte zuerst die Host-Anwendung installieren.",
    ),
]


def _detect_plugin_soft_error(output: str) -> str | None:
    """Soft-Error-Detection fuer Plugin-Type.

    Pattern-Match auf SOFTSHELF_PROCESS_RUNNING (9020) und
    SOFTSHELF_PLUGIN_HOST_MISSING (9030) Markers im stdout.
    """
    if not output:
        return None
    lower = output.lower()
    for needle, message in _PLUGIN_SOFT_ERROR_PATTERNS:
        if needle in lower:
            return message
    return None


def _detect_winget_soft_error(output: str) -> str | None:
    """Sucht im winget-Output nach bekannten 'fake success' Mustern.

    Reihenfolge:
      1. Erfolgs-Hints (z.B. "no newer package versions are available") → None
      2. Hard-Error-Patterns → Fehlermeldung
      3. Sonst → None
    """
    if not output:
        return None
    lower = output.lower()
    # 1. Erst die echten Erfolgs-Hints raussortieren — sonst landen sie in
    #    den Hard-Error-Patterns die "no installed package found" matchen.
    for hint in _WINGET_SUCCESS_HINTS:
        if hint in lower:
            return None
    for needle, message in _WINGET_SOFT_ERROR_PATTERNS:
        if needle in lower:
            return message
    return None


# ── Choco Dispatch ────────────────────────────────────────────────────────────

# Choco's exit codes:
#   0    - success
#   1    - generic error
#   1641 - reboot initiated
#   3010 - reboot required (success)
#   404  - download failure (was the 3cx case)
# Wir werten 0/1641/3010 als Erfolg.
_CHOCO_SUCCESS_CODES = {0, 1641, 3010}
# Eigene Pakete (MSI/EXE): 1641 = Neustart eingeleitet, 3010 = Neustart noetig
_CUSTOM_SUCCESS_CODES = {0, 1641, 3010}

# winget exit codes die als "ist eigentlich Erfolg" gewertet werden:
#   0           - normaler Erfolg
#   -1978335212 - kein (installiertes) Paket gefunden: bei upgrade/uninstall
#                 "nicht installiert"; bei install = ID nicht in der Quelle,
#                 dort in receive_callback als Fehler reklassifiziert
#   -1978335189 - kein Upgrade verfügbar (= bereits aktuell)
_WINGET_SUCCESS_CODES = {0, -1978335212, -1978335189}

# Bekannte Choco-Soft-Error Patterns im stdout (selbst wenn exit != 0)
_CHOCO_SOFT_ERROR_PATTERNS: list[tuple[str, str]] = [
    (
        "likely broken for foss users",
        "Das Chocolatey-Paket ist auf der Community-Version nicht installierbar — der Installer-Download verlangt einen Lizenzschlüssel oder ein privates CDN. Auf https://docs.chocolatey.org/en-us/features/private-cdn dokumentiert.",
    ),
    (
        "the remote server returned an error: (404)",
        "Der Installer-Download von der Hersteller-URL ist 404 — das Paket ist im Chocolatey-Repo aufgeführt, der Download-Link beim Hersteller existiert aber nicht mehr.",
    ),
    (
        "please also run the command",
        "Choco hat ein abhängiges Sub-Paket nicht entfernen können (typisch bei Metapaketen wie 'vlc' → 'vlc.install'). Müsste eigentlich von --remove-dependencies abgedeckt sein — falls nicht, manuell auf dem Agent das Sub-Paket hinterher uninstallen.",
    ),
    (
        "is not installed. cannot uninstall",
        "Choco meldet das Paket als nicht installiert — entweder schon entfernt, oder als Metapaket nur ein Marker für eine andere Choco-Variante (z.B. 'vlc' vs 'vlc.install').",
    ),
    (
        "is pinned",
        "Das Paket ist auf dem Gerät per 'choco pin' festgehalten und wird nicht aktualisiert.",
    ),
    (
        "the upgrade of",
        "Choco-Update fehlgeschlagen — siehe Choco-Log auf dem Agent (C:\\ProgramData\\chocolatey\\logs\\chocolatey.log).",
    ),
    (
        "the install of",
        "Choco-Install fehlgeschlagen — siehe Choco-Log auf dem Agent (C:\\ProgramData\\chocolatey\\logs\\chocolatey.log).",
    ),
]

# Pattern für „Chocolatey installed X/Y packages" wo X < Y (partial success)
_CHOCO_PARTIAL_RE = re.compile(
    r"chocolatey\s+(?:installed|upgraded|uninstalled)\s+(\d+)/(\d+)\s+packages?"
)


def _detect_choco_soft_error(output: str, exit_code: int | None) -> str | None:
    """Bestimmt ob ein Choco-Lauf trotz technischem 'Erfolg' inhaltlich
    fehlgeschlagen ist. Returns Fehlermeldung oder None."""
    if exit_code is not None and exit_code not in _CHOCO_SUCCESS_CODES:
        # Echter Fehler. Wir picken die hilfreichste bekannte Meldung
        # oder fallen auf die letzten paar Zeilen zurück.
        if output:
            lower = output.lower()
            for needle, message in _CHOCO_SOFT_ERROR_PATTERNS:
                if needle in lower:
                    return f"{message} (ExitCode {exit_code})"
        return f"choco beendete mit ExitCode {exit_code}"
    if not output:
        return None
    lower = output.lower()

    # Partial success: „Chocolatey uninstalled 1/2 packages" — exit ist 0
    # weil mindestens eines erfolgreich war, aber wir wollen den User
    # informieren dass nicht alles weg ist.
    # "already installed" ist kein Fehler — Software ist da (nur bei
    # `choco install`; ein Update laeuft ueber `choco upgrade`)
    if "already installed" in lower:
        return None
    # `choco upgrade` auf ein aktuelles Paket: „upgraded 0/1", aber kein Fehler
    if "is the latest version available" in lower:
        return None

    m = _CHOCO_PARTIAL_RE.search(lower)
    if m:
        done = int(m.group(1))
        total = int(m.group(2))
        if done < total:
            for needle, message in _CHOCO_SOFT_ERROR_PATTERNS:
                if needle in lower:
                    return f"Nur {done} von {total} Choco-Paketen erledigt — {message}"
            return f"Nur {done} von {total} Choco-Paketen erledigt — siehe Choco-Log auf dem Agent."

    if "0/1 packages" in lower or "1/1 packages failed" in lower:
        for needle, message in _CHOCO_SOFT_ERROR_PATTERNS:
            if needle in lower:
                return message
        return "Choco-Install fehlgeschlagen — Detail im Choco-Log auf dem Agent"

    # Choco hat einen interaktiven Prompt aufgerufen (passiert bei
    # Metapaketen wenn --remove-dependencies trotzdem nicht greift)
    if "timeout or your choice of" in lower or "is not a valid selection" in lower:
        return "Choco wartete auf eine interaktive Antwort und hat den Timeout abgewartet — wahrscheinlich ein Metapaket bei dem ein abhängiges Sub-Paket geprüft werden sollte. Im Choco-Log auf dem Agent steht der Kontext."
    return None


_CHOCO_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-]{0,99}$")

# winget ExitCode fuer "kein Installer fuer machine scope"
_WINGET_NO_APPLICABLE_INSTALLER = -1978335216
# winget ExitCode 0x8A150014 bei uninstall: "kein installiertes Paket gefunden"
# (bei install/upgrade dagegen „bereits installiert", dort ein Erfolg)
_WINGET_NO_INSTALLED_PACKAGE = -1978335212
# Ein Update, das winget fuer dieses System ablehnt (Exit -1978335189, Text in
# der Ausgabe), und die Locale der zweiten Wiederholung (receive_callback)
_WINGET_NOT_APPLICABLE_HINT = "does not apply to your system or requirements"
_WINGET_RETRY_LOCALE = "en-US"
# Ein Update mit anderer Installer-Technologie als die installierte Version
# (Exit 0x8A15008E, Text in der Ausgabe): winget verlangt Deinstallieren und
# Neuinstallieren (receive_callback)
_WINGET_INSTALL_TECH_MISMATCH = -1978335090
_WINGET_TECH_MISMATCH_HINT = "install technology is different"
# action_log-Status eines Versuchs, dem ein Retry folgt: kein Fehler (noch
# nicht), der Kiosk-Verlauf blendet ihn aus; das Ergebnis traegt der Retry
_STATUS_RETRIED = "retried"


_CHOCO_VERSION_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-+]{0,49}$")


async def _choco_action(
    agent_id: str, package_name: str, *,
    version_pin: str | None = None, force: bool = False,
) -> str:
    """install oder upgrade fuer ein choco-Paket — analog zum winget-Pfad:
    upgrade, wenn der Scan das Paket installiert UND mit verfuegbarem Update
    meldet. Reinstall (force) bleibt install --force. Steht das Paket schon
    auf der gepinnten Version, bleibt es beim (no-op) install."""
    if force:
        return "install"
    st = (await database.get_agent_choco_state(agent_id)).get(package_name.lower())
    if not (st and st.get("installed_version") and st.get("available_version")):
        return "install"
    if version_pin:
        from winget_catalog import versions_equivalent
        if versions_equivalent(st["installed_version"], version_pin):
            return "install"
    return "upgrade"


async def intended_install_action(
    agent_id: str, pkg: dict, *,
    version_pin: str | None = None, force: bool = False,
) -> str:
    """install oder upgrade — genau so, wie dispatch_install_for_agent es
    beim Zustellen entscheidet. Schon beim Einreihen benutzt, damit
    Warteschlange, Verlauf und Kiosk ein Update als Update zeigen."""
    ptype = pkg.get("type") or "choco"
    if force:
        return "install"
    if ptype == "winget":
        st = (await database.get_agent_winget_state(agent_id)).get(pkg["name"])
        if st and st.get("installed_version") and st.get("available_version"):
            return "upgrade"
        return "install"
    if ptype == "choco":
        return await _choco_action(
            agent_id, pkg["name"], version_pin=version_pin or pkg.get("version_pin"),
        )
    return "install"


def _build_choco_command(
    action: str, package_name: str, version: str | None = None,
    force: bool = False, process_check: str = "",
) -> str:
    """
    Baut den PowerShell-Wrapper für `choco install/uninstall <name>`. Wird
    via Tactical run_command als SYSTEM ausgeführt, output kommt zurück
    damit wir Soft-Errors detecten und im UI zeigen können.

    Optional version pin (install/upgrade): erzwingt eine bestimmte choco-
    Paket-Version via `--version=...`.

    upgrade: `choco install` aktualisiert ein installiertes Paket NICHT —
    es meldet nur „already installed ... try upgrade" mit Exit 0. Ein Update
    braucht deshalb `choco upgrade`.

    process_check (install/upgrade): laeuft einer der Prozesse, bricht der
    Lauf vor choco mit Exit 9020 ab — wie beim winget-Pfad. Sonst laedt ein
    Setup, das offene Programme nicht schliessen darf, erst Gigabytes und scheitert.
    """
    if action not in ("install", "upgrade", "uninstall", "downgrade"):
        raise ValueError(f"unsupported choco action: {action}")
    if not _CHOCO_NAME_RE.fullmatch(package_name):
        raise HTTPException(status_code=400, detail=f"Ungültiger choco-Paketname: {package_name!r}")
    if version is not None and not _CHOCO_VERSION_RE.fullmatch(version):
        raise HTTPException(status_code=400, detail=f"Ungültige choco-Version: {version!r}")
    if action == "downgrade" and not version:
        raise HTTPException(status_code=400, detail="Downgrade braucht eine Ziel-Version (version_pin)")
    safe = package_name  # regex-validiert, keine Escapes nötig
    if action in ("install", "downgrade"):
        ver_arg = f" --version='{version}'" if version else ""
        # --force = Reinstall (choco skipped sonst bereits installierte
        # Pakete mit „already installed"); gesetzt vom Reinstall-Button.
        # downgrade: --allow-downgrade + --force erzwingt den Wechsel auf die
        # (aeltere) gepinnte Version; choco lehnt sonst „a newer version is
        # already installed" ab.
        force_arg = " --force" if (force or action == "downgrade") else ""
        downgrade_arg = " --allow-downgrade" if action == "downgrade" else ""
        choco_args = f"install '{safe}' -y --no-progress --limit-output{force_arg}{downgrade_arg}{ver_arg}"
    elif action == "upgrade":
        ver_arg = f" --version='{version}'" if version else ""
        choco_args = f"upgrade '{safe}' -y --no-progress --limit-output{ver_arg}"
    else:
        # --remove-dependencies (-x) entfernt zusätzlich alle Sub-Pakete die
        # NUR von diesem Paket benötigt wurden. Wichtig für Metapakete wie
        # 'vlc' das eigentlich 'vlc.install' wrappt — ohne diesen Flag
        # bleibt 'vlc.install' nach `choco uninstall vlc` zurück und choco
        # fragt interaktiv nach (Timeout = Sub-Paket wird nicht entfernt).
        # --force: bricht nicht ab wenn der Uninstaller fehlt oder
        # Dependencies im Weg sind — räumt auch ghost-packages auf (z.B.
        # peazip wo der App-Ordner weg ist, aber C:\ProgramData\chocolatey\
        # lib\peazip\ noch existiert).
        # KEIN --skip-autouninstaller: choco MUSS den nativen Uninstaller
        # aufrufen (MSI/EXE aus Registry), sonst wird nur das choco-Tracking
        # entfernt aber die Software bleibt installiert.
        choco_args = (
            f"uninstall '{safe}' -y --force --remove-dependencies "
            f"--no-progress --limit-output"
        )

    # Wichtig: Wir exitieren IMMER mit 0 und kodieren den echten ExitCode
    # in einer Marker-Zeile am Ende des stdout. Hintergrund: PowerShell's
    # `Write-Error` + `exit non-zero` erzeugt einen Error-Record mit dem
    # gesamten Script-Body als InvocationInfo, und Tactical's run_command-
    # Response enthält dann NUR diesen Error-Record — die `Write-Output`-
    # Zeilen mit dem echten choco-stdout (inkl. wertvoller Fehlermeldungen
    # wie „vlc is not installed") gehen verloren. Mit „immer exit 0" landen
    # alle stdout-Zeilen sauber bei uns, und Python parsed den Marker.
    process_check_block = (
        _build_process_check_block(process_check)
        if action in ("install", "upgrade") and process_check else ""
    )
    return f"""$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
{process_check_block}
# Feste Orte zuerst, PATH zuletzt (Ergebnis laeuft als SYSTEM).
$choco = $null
$chocoCands = @()
$chocoRoot = [Environment]::GetEnvironmentVariable('ChocolateyInstall', 'Machine')
if ($chocoRoot) {{ $chocoCands += (Join-Path $chocoRoot 'bin\\choco.exe') }}
$chocoCands += 'C:\\ProgramData\\chocolatey\\bin\\choco.exe'
foreach ($c in $chocoCands) {{
    if (-not $choco -and (Test-Path -LiteralPath $c)) {{ $choco = $c }}
}}
if (-not $choco) {{
    $cmd = Get-Command choco.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) {{ $choco = $cmd.Source }}
}}
if (-not $choco) {{
    _sfProgress "choco ist nicht installiert (Chocolatey fehlt auf dem Agent)"
    cmd /c "exit 9009"
}}
if ($choco) {{
    _sfProgress "Starte choco {choco_args.split()[0]}..."
    $out = (& $choco {choco_args} 2>&1) -join "`n"
    _sfProgress $out
}}
"""


# _run_choco_one, _run_choco_command_bg, _run_one_winget, _run_winget_command_bg
# entfernt — alle Pakettypen nutzen jetzt _deliver_command_bg + Callback.
_QUEUE_REASON_TEXT = {
    "agent_offline": "Gerät nicht erreichbar",
    "agent_unknown": "Gerät nicht erreichbar",
    "rmm_unreachable": "Verwaltung nicht erreichbar",
    "delivery_failed": "Zustellung wird wiederholt",
    "dispatch_error": "Zustellung wird wiederholt",
    "client_build_missing": "Update noch nicht bereit",
    "client_update_throttle": "Wartet auf freien Update-Platz",
    "restart": "Wird gleich erneut gestartet",
}


@router.get("/queue")
async def kiosk_queue(token: dict = Depends(verify_machine_token)):
    """Warteschlange des eigenen Geraets fuer den Tray. Eigene Kiosk-Aktionen
    mit Namen und Abbruch-Moeglichkeit, alles andere als 'IT-Wartung'."""
    agent_id = token["agent_id"]
    items, current = [], None
    for r in await database.list_agent_queue(agent_id):
        own = (r.get("triggered_by") or "").startswith("kiosk") and not r.get("workflow_run_id")
        name = (r.get("display_name") or r["package_name"]) if own else "IT-Wartung"
        if r["status"] != "queued" and (r.get("lane") or "installer") == "installer" and current is None:
            current = name
        items.append({
            "log_id": r["id"],
            "package_name": r["package_name"] if own else None,
            "display_name": name,
            "action": r["action"] if own else None,
            "status": r["status"],
            "position": r["position"] or None,
            "reason": _QUEUE_REASON_TEXT.get(r.get("queue_reason") or ""),
            "own": own,
            "can_cancel": own and r["status"] == "queued",
            "since": r.get("since"),
        })
    return {"installer": {"busy": current is not None, "current": current}, "items": items}


# Klartext fuer den Kiosk-Verlauf. Nur dokumentierte Codes: MSI
# (Windows Installer) und winget (APPINSTALLER_CLI_ERROR_*).
# Wrapper-/Fortschrittszeilen, die im Fehlertext nichts zu suchen haben
_OUTPUT_NOISE = (
    "command gestartet", "sende ergebnis", "starte winget", "starte choco",
    "this application is licensed", "microsoft is not responsible",
    "downloading ", "successfully verified", "starting package install",
    "found ", "chocolatey v", "installing the following", "by installing, you accept",
)


def _meaningful_lines(output: str | None, max_lines: int = 3) -> list[str]:
    """Letzte aussagekraeftige Zeilen eines Agent-Outputs (ohne Wrapper-
    Meldungen, Fortschrittsbalken und Leerzeilen)."""
    keep = []
    for ln in (output or "").splitlines():
        t = ln.strip()
        if not t or t.lower().startswith(_OUTPUT_NOISE):
            continue
        if not any(ch.isalnum() for ch in t) or any(ch in t for ch in "\u2588\u2593\u2592\u2591"):
            continue  # Fortschrittsbalken (winget: "██████  148 MB / 148 MB")
        keep.append(t[:300])
    return keep[-max_lines:]


def _with_output_lines(output: str | None, headline: str) -> str:
    """Fehlertext = aussagekraeftige Output-Zeilen + Code-Zeile."""
    lines = _meaningful_lines(output)
    return "\n".join(lines + [headline])[:500] if lines else headline


_EXIT_REASON = {
    9020: "Das Programm ist noch geöffnet — bitte schließen und erneut versuchen.",
    9030: "Die zugehörige Anwendung für dieses Plugin ist nicht installiert.",
    -1978334964: "Installation abgebrochen — meist ist das Programm noch geöffnet. Bitte schließen und erneut versuchen.",
    9031: "Installation hing und wurde nach Zeitlimit abgebrochen. Bitte offene Programme schließen und erneut versuchen.",
    9032: "winget ließ sich auf dem Gerät nicht starten.",
    1602: "Installation wurde abgebrochen.",
    1603: "Schwerer Fehler im Installer.",
    1605: "Das Programm ist nicht installiert.",
    1618: "Es lief gerade eine andere Installation.",
    1619: "Installationspaket konnte nicht geöffnet werden (Download unvollständig?).",
    1620: "Installationspaket konnte nicht geöffnet werden (Download unvollständig?).",
    1625: "Durch eine Richtlinie verboten.",
    1633: "Dieses Gerät wird vom Installer nicht unterstützt.",
    1638: "Eine andere Version ist bereits installiert.",
    -1978335212: "Paket in der Quelle nicht gefunden.",
    -1978335216: "Kein passender Installer für dieses Gerät.",
    # winget Installationsfehler 0x8A1501xx
    -1978334975: "Das Programm ist noch geöffnet — bitte schließen und erneut versuchen.",
    -1978334974: "Es lief gerade eine andere Installation.",
    -1978334973: "Dateien sind in Benutzung — betroffene Programme schließen und erneut versuchen.",
    -1978334971: "Nicht genug Speicherplatz.",
    -1978334969: "Keine Netzwerkverbindung.",
    -1978334967: "Neustart nötig, um die Installation abzuschließen.",
    -1978334966: "Vor der Installation ist ein Neustart nötig.",
    -1978334963: "Bereits installiert.",
    -1978334962: "Eine neuere Version ist bereits installiert.",
    -1978334961: "Durch eine Richtlinie blockiert.",
    -1978334959: "Das Programm ist noch geöffnet — bitte schließen und erneut versuchen.",
}
# (Muster im technischen Text, Klartext) — erster Treffer gewinnt
_TEXT_REASON = (
    ("neustart steht aus", "Übersprungen: Auf dem Gerät steht ein Neustart aus. Bitte neu starten und erneut versuchen."),
    ("in use by a different application", "Das Programm ist noch geöffnet — bitte schließen und erneut versuchen."),
    ("nicht geantwortet", "Zeitüberschreitung: Der Installer hat nicht rechtzeitig geantwortet."),
    ("unable to find package", "Paket in der Quelle nicht gefunden."),
    ("no package found", "Paket in der Quelle nicht gefunden."),
    ("download failed", "Download fehlgeschlagen."),
    ("existiert nicht in tactical", "Gerät war nicht erreichbar."),
    ("rmm-aufruf fehlgeschlagen", "Gerät war nicht erreichbar."),
    ("queue ttl", "Zu lange gewartet — automatisch verworfen."),
    ("zeitlimit", "Zeitüberschreitung."),
)
_HISTORY_STATUS = {
    "queued": "Wartet", "pending": "Wird gestartet", "running": "Läuft",
    "success": "Erfolgreich", "error": "Fehlgeschlagen",
    "skipped": "Übersprungen", "cancelled": "Abgebrochen",
    "retried": "Erneut versucht",
}


def _kiosk_reason(entry: dict) -> str | None:
    """Kurzer Grund fuer Fehler/Abbruch, verstaendlich fuer Endanwender."""
    status = entry.get("status")
    if status not in ("error", "cancelled", "skipped"):
        return None
    ec = entry.get("exit_code")
    if status == "error" and isinstance(ec, int) and ec in _EXIT_REASON:
        return _EXIT_REASON[ec]
    text = (entry.get("error_summary") or "").strip()
    low = text.lower()
    for pattern, reason in _TEXT_REASON:
        if pattern in low:
            return reason
    if status == "cancelled":
        return "Abgebrochen."
    if status == "skipped":
        return "Übersprungen."
    if text:
        return text.splitlines()[-1][:160]
    return f"Fehlgeschlagen (Code {ec})." if ec not in (None, 0) else "Fehlgeschlagen."


def _history_detail(entry: dict) -> str | None:
    """Technische Details fuer den Verlauf: der Agent-Output (ohne die
    Wrapper-Zeilen), bei fehlendem Output der Fehlertext."""
    if entry.get("status") not in ("error", "skipped", "cancelled"):
        return None
    out = entry.get("stdout") or ""
    lines = [ln.rstrip() for ln in out.splitlines()
             if ln.strip() and ln.strip().lower() not in ("command gestartet", "sende ergebnis...")]
    text = "\n".join(lines).strip() or (entry.get("error_summary") or "").strip()
    return text[-2000:] or None


@router.get("/history")
async def kiosk_history(token: dict = Depends(verify_machine_token)):
    """Verlauf des eigenen Geraets fuer den Tray-Tab 'Verlauf': was lief,
    mit welchem Ergebnis und — bei Fehlern — warum."""
    items = []
    for r in await database.list_agent_history(token["agent_id"]):
        if r["status"] == _STATUS_RETRIED:
            continue    # ein Versuch mit Retry: das Ergebnis zeigt der Retry
        items.append({
            "log_id": r["id"],
            "package_name": r["package_name"],
            "display_name": r.get("display_name") or r["package_name"],
            "pkg_type": r["pkg_type"],
            "action": r["action"],
            "status": r["status"],
            "status_label": _HISTORY_STATUS.get(r["status"], r["status"]),
            "own": (r.get("triggered_by") or "").startswith("kiosk"),
            "reason": _kiosk_reason(r),
            "detail": _history_detail(r),
            "exit_code": r.get("exit_code"),
            "created_at": r.get("created_at"),
            "completed_at": r.get("completed_at"),
        })
    return {"items": items}


@router.post("/queue/{log_id}/cancel")
async def kiosk_queue_cancel(log_id: int, token: dict = Depends(verify_machine_token)):
    """Eigenen, noch wartenden Kiosk-Eintrag abbrechen."""
    if not await database.cancel_own_kiosk_action(token["agent_id"], log_id):
        raise HTTPException(
            status_code=409,
            detail="Kann nicht abgebrochen werden — die Aktion läuft bereits oder wurde nicht von Ihnen gestartet.",
        )
    return {"ok": True}


@router.post("/install", response_model=SoftwareResponse)
async def install_package(
    body: SoftwareRequest,
    token: dict = Depends(verify_machine_token),
):
    """Kiosk-Install. Wird nur noch eingereiht — zugestellt wird ueber die
    Warteschlange, hoechstens ein Installer-Op gleichzeitig pro Agent."""
    agent_id = token["agent_id"]
    hostname = token["hostname"]
    _ag_row = await database.get_agent(agent_id)
    _u = ((_ag_row or {}).get('logged_in_user') or '').strip()
    triggered_by = f"kiosk:{_u}" if _u else "kiosk"

    pkg = await database.get_package(body.package_name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht freigegeben")

    ptype = pkg.get("type") or "choco"
    # Validierung VOR dem Einreihen — ein kaputter Eintrag soll nicht erst
    # beim Zustellen auffallen.
    if ptype == "winget":
        _check_winget_id(body.package_name)
    else:
        if not _is_safe_package_name(body.package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        if ptype == "plugin" and not pkg.get("sha256"):
            raise HTTPException(status_code=500, detail="Plugin-Paket ohne Datei-Hash")
        if ptype == "custom" and not pkg.get("sha256"):
            raise HTTPException(status_code=500, detail="Custom-Paket ohne Datei-Hash")
    action = await intended_install_action(agent_id, pkg)

    await _kiosk_guard(agent_id, pkg, action)
    res = await action_queue.enqueue(
        agent_id, hostname, pkg, action,
        priority=database.PRIO_INTERACTIVE, triggered_by=triggered_by,
    )
    return _kiosk_queue_response(pkg, hostname, action, res)


@router.post("/uninstall", response_model=SoftwareResponse)
async def uninstall_package(
    body: SoftwareRequest,
    token: dict = Depends(verify_machine_token),
):
    """Kiosk-Uninstall, ueber die Warteschlange."""
    agent_id = token["agent_id"]
    hostname = token["hostname"]
    _ag_row = await database.get_agent(agent_id)
    triggered_by = f"kiosk:{(_ag_row or {}).get('logged_in_user') or '?'}"

    pkg = await database.get_package(body.package_name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht freigegeben")

    ptype = pkg.get("type") or "choco"
    if ptype == "winget":
        _check_winget_id(body.package_name)
    else:
        if not _is_safe_package_name(body.package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        if ptype == "custom" and not (pkg.get("uninstall_cmd") or "").strip():
            raise HTTPException(
                status_code=400,
                detail="Für dieses Paket ist keine Deinstallation hinterlegt.",
            )

    await _kiosk_guard(agent_id, pkg, "uninstall")
    res = await action_queue.enqueue(
        agent_id, hostname, pkg, "uninstall",
        priority=database.PRIO_INTERACTIVE, triggered_by=triggered_by,
    )
    return _kiosk_queue_response(pkg, hostname, "uninstall", res)


# ── Shared dispatch helpers (für admin-driven bulk + profile apply) ───────────

_INTENT_FAMILY = {"install": "install", "upgrade": "install", "reinstall": "install",
                  "uninstall": "uninstall", "downgrade": "downgrade"}


def _validate_for_queue(pkg: dict, action: str) -> None:
    """Billige Vorab-Pruefung beim Einreihen, damit offensichtliche Fehler
    sofort als HTTP-Fehler zurueckkommen statt erst beim Zustellen."""
    name = pkg["name"]
    ptype = pkg.get("type") or "choco"
    if ptype == "winget":
        _check_winget_id(name)
    elif not _is_safe_package_name(name):
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    if action in ("install", "upgrade", "reinstall") and ptype in ("custom", "plugin") \
            and not pkg.get("sha256"):
        raise HTTPException(status_code=400, detail=f"{ptype}-Paket ohne aktive Version")
    if action == "uninstall" and ptype == "custom" and not (pkg.get("uninstall_cmd") or "").strip():
        raise HTTPException(status_code=400, detail="Für dieses Paket ist keine Deinstallation hinterlegt.")


async def dispatch_winget_adhoc_uninstall(
    agent_id: str, hostname: str, winget_id: str, *,
    existing_log_id: int | None = None, triggered_by: str | None = None,
) -> int:
    """`winget uninstall --id` fuer ein beliebiges Paket — auch ausserhalb
    der Whitelist (Agent-Detail: unerwuenschte Software aufraeumen).
    Wird vom Queue-Drain mit existing_log_id aufgerufen. Returns log_id."""
    _check_winget_id(winget_id)
    pkg = await database.get_package(winget_id)
    display_name = pkg["display_name"] if pkg else winget_id
    # Paritaet zu dispatch_uninstall_for_agent: hinterlegter Override greift
    # auch hier, msstore-IDs brauchen --source msstore + User-Kontext.
    inner_cmd = _build_winget_command(
        "uninstall", winget_id, display_name=display_name,
        uninstall_override=((pkg or {}).get("uninstall_cmd") or "").strip(),
        timeout_s=await _winget_timeout_s(pkg),
    )
    job_id = _generate_job_id()
    cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
    log_id = await _register_or_reuse_log(
        existing_log_id, agent_id=agent_id, hostname=hostname,
        package_name=winget_id, display_name=display_name,
        pkg_type="winget", action="uninstall", job_id=job_id,
        triggered_by=triggered_by,
    )
    _spawn_bg(_deliver_command_bg(
        agent_id, hostname, winget_id, display_name,
        cmd, "uninstall", "winget", log_id=log_id,
        run_as_user=_winget_run_as_user(winget_id, pkg),
    ))
    return log_id


async def dispatch_winget_adhoc_upgrade(
    agent_id: str, hostname: str, winget_id: str, *,
    existing_log_id: int | None = None, triggered_by: str | None = None,
) -> int:
    """`winget upgrade --id` fuer ein Paket ausserhalb der Whitelist
    (Agent-Detail 'Alle updaten': der Scan meldet ein Update fuer Software,
    die nicht ueber Softshelf verteilt wird). Ohne --scope machine — sonst
    sieht winget per-user installierte Pakete nicht. Returns log_id."""
    _check_winget_id(winget_id)
    pkg = await database.get_package(winget_id)
    display_name = pkg["display_name"] if pkg else winget_id
    inner_cmd = _build_winget_command(
        "upgrade", winget_id, None, include_scope_machine=False,
        display_name=display_name, timeout_s=await _winget_timeout_s(pkg),
    )
    job_id = _generate_job_id()
    cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
    log_id = await _register_or_reuse_log(
        existing_log_id, agent_id=agent_id, hostname=hostname,
        package_name=winget_id, display_name=display_name,
        pkg_type="winget", action="upgrade", job_id=job_id,
        triggered_by=triggered_by,
    )
    _spawn_bg(_deliver_command_bg(
        agent_id, hostname, winget_id, display_name,
        cmd, "upgrade", "winget", log_id=log_id,
        run_as_user=_winget_run_as_user(winget_id, pkg),
    ))
    return log_id


async def _enqueue_dispatch(
    agent_id: str, hostname: str, pkg: dict, action: str, *,
    triggered_by: str | None, request: dict | None = None,
) -> dict:
    """Frischer Aufruf eines dispatch_*_for_agent (kein Queue-Drain, kein
    Workflow-Step): nur einreihen, zugestellt wird ueber action_queue.

    Rueckgabe kompatibel zum frueheren Gate-Ergebnis (queued, log_id,
    queued_reason, message), die Aufrufer verteilen es per **result."""
    _validate_for_queue(pkg, action)
    res = await action_queue.enqueue(
        agent_id, hostname, pkg, action,
        priority=database.priority_for(triggered_by),
        triggered_by=triggered_by, request=request,
    )
    name = pkg.get("display_name") or pkg["name"]
    out = {"action": action, "package_name": pkg["name"],
           "type": pkg.get("type") or "choco", "log_id": res.get("log_id")}
    if res.get("duplicate"):
        open_action = res.get("action") or ""
        if _INTENT_FAMILY.get(open_action, open_action) != _INTENT_FAMILY.get(action, action):
            raise HTTPException(
                status_code=409,
                detail=(f"Für '{name}' auf {hostname} ist bereits eine andere Aktion "
                        f"offen ({open_action}). Bitte abwarten."),
            )
        out.update({
            "duplicate": True, "queued": res.get("status") == "queued",
            "status": res.get("status"),
            "message": f"Für '{name}' auf {hostname} ist diese Aktion bereits offen.",
        })
        return out
    if res.get("started"):
        out.update({"queued": False, "status": "started"})
        return out
    reason = res.get("reason") or "agent_busy"
    if reason in ("agent_offline", "agent_unknown", "rmm_unreachable"):
        msg = f"'{name}' ist vorgemerkt — {hostname} ist gerade nicht erreichbar, startet bei Verbindung."
    elif res.get("current"):
        msg = (f"'{name}' ist auf {hostname} in der Warteschlange (Position "
               f"{res.get('position')}), startet nach '{res['current']}'.")
    else:
        msg = f"'{name}' ist auf {hostname} in der Warteschlange (Position {res.get('position')})."
    out.update({"queued": True, "status": "queued", "position": res.get("position"),
                "queued_reason": reason, "message": msg})
    return out


async def _register_or_reuse_log(
    existing_log_id: int | None,
    *, agent_id: str, hostname: str, package_name: str, display_name: str,
    pkg_type: str, action: str, job_id: str, metadata: str | None = None,
    workflow_run_id: int | None = None,
    triggered_by: str | None = None,
) -> int:
    """Erzeugt neuen action_log-Eintrag ODER nutzt den vorhandenen (queued)
    Eintrag wieder (Queue-Tick). Returns log_id."""
    if existing_log_id:
        ok = await database.repurpose_queued_action_log(
            existing_log_id, job_id=job_id, metadata=metadata, action=action,
        )
        if ok:
            return existing_log_id
    return await database.create_action_log(
        agent_id, hostname, package_name, display_name, pkg_type, action,
        job_id=job_id, metadata=metadata, workflow_run_id=workflow_run_id,
        triggered_by=triggered_by,
    )


async def _try_queue_if_offline(
    agent_id: str, hostname: str, pkg: dict, action: str,
    triggered_by: str | None = None,
) -> dict | None:
    """Pre-Flight + Auto-Queue Helper. Wenn Agent offline:
    legt action_log mit status='queued' an und gibt
    `{"queued": True, "log_id": ..., "reason": ...}` zurueck.
    Wenn online oder check unklar: gibt None zurueck (Caller dispatched normal).

    Wird von dispatch_install_for_agent/dispatch_uninstall_for_agent mit
    `queue_if_offline=True` aufgerufen — typisch fuer bulk/profile-apply
    Pfade ohne UI-Confirm-Dialog.
    """
    try:
        info = await get_rmm_client().check_agent_status(agent_id)
    except Exception:
        # Wenn Check selbst nicht geht — kein Auto-Queue, normaler Dispatch
        # (knallt dann ggf. spaeter mit Tactical-Fehler, sichtbar in action_log).
        return None
    status = (info or {}).get("status") or "unknown"
    if status == "online":
        return None
    # Dedup: schon ein queued/pending/running fuer dieses (agent, package)?
    existing = await database.has_pending_action(agent_id, pkg["name"], action=action)
    if existing:
        return {"queued": False, "skipped": True, "existing_id": existing["id"]}
    log_id = await database.create_queued_action_log(
        agent_id=agent_id, hostname=hostname,
        package_name=pkg["name"],
        display_name=pkg.get("display_name") or pkg["name"],
        pkg_type=pkg.get("type") or "custom",
        action=action,
        triggered_by=triggered_by,
    )
    return {"queued": True, "log_id": log_id, "reason": status}


_EXT_ID_RE = re.compile(r"^[a-p]{32}$")
_EXT_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_CHROME_POLICY_BASES = (
    r"HKLM:\SOFTWARE\Policies\Google\Chrome",
    r"HKLM:\SOFTWARE\Policies\Microsoft\Edge",
)


def _ext_managed_cfg_ps(ext_id: str, managed_cfg: dict) -> str:
    """PS-Zeilen, die die managed-config-Werte unter 3rdparty\\extensions\\<id>\\policy
    setzen. str->String, bool/int->DWord. Keys whitelisted, Werte escaped."""
    lines = []
    for k, v in (managed_cfg or {}).items():
        if not _EXT_KEY_RE.fullmatch(str(k)):
            continue
        if isinstance(v, bool):
            lines.append(f'  New-ItemProperty -Path $pol -Name "{k}" -Value {1 if v else 0} -PropertyType DWord -Force | Out-Null')
        elif isinstance(v, int):
            lines.append(f'  New-ItemProperty -Path $pol -Name "{k}" -Value {int(v)} -PropertyType DWord -Force | Out-Null')
        else:
            safe = _ps_quote(str(v))
            lines.append(f"  New-ItemProperty -Path $pol -Name \"{k}\" -Value '{safe}' -PropertyType String -Force | Out-Null")
    return "\n".join(lines)


async def _build_extension_install_command(pkg: dict) -> str:
    """PS: forciert die Extension via ExtensionInstallForcelist + managed config
    fuer Chrome UND Edge. Update-URL zeigt auf den Softshelf-Hosting-Endpoint."""
    import json as _json
    ext_id = pkg.get("ext_id") or ""
    if not _EXT_ID_RE.fullmatch(ext_id):
        raise HTTPException(status_code=500, detail="Paket hat keine gueltige ext_id")
    proxy_url = (await _public_proxy_url()).rstrip("/")
    update_url = f"{proxy_url}/ext/{ext_id}/update.xml"
    try:
        cfg = _json.loads(pkg.get("ext_managed_cfg") or "{}")
    except Exception:
        cfg = {}
    cfg_ps = _ext_managed_cfg_ps(ext_id, cfg)
    bases_ps = ",".join(f"'{b}'" for b in _CHROME_POLICY_BASES)
    return f"""
$ErrorActionPreference = 'Stop'
$extId = '{ext_id}'
$entry = "$extId;{update_url}"
foreach ($base in @({bases_ps})) {{
  $fl = Join-Path $base 'ExtensionInstallForcelist'
  New-Item -Path $fl -Force | Out-Null
  $slot = $null; $max = 0
  $props = Get-ItemProperty -Path $fl -ErrorAction SilentlyContinue
  if ($props) {{
    foreach ($p in $props.PSObject.Properties) {{
      if ($p.Name -match '^[0-9]+$') {{
        if ([int]$p.Name -gt $max) {{ $max = [int]$p.Name }}
        if ($p.Value -like "$extId;*") {{ $slot = $p.Name }}
      }}
    }}
  }}
  if (-not $slot) {{ $slot = ($max + 1).ToString() }}
  New-ItemProperty -Path $fl -Name $slot -Value $entry -PropertyType String -Force | Out-Null
  $pol = Join-Path $base ('3rdparty\\extensions\\' + $extId + '\\policy')
  New-Item -Path $pol -Force | Out-Null
{cfg_ps}
}}
Write-Output "Extension $extId forciert (Chrome + Edge)"
""".strip()


def _build_extension_uninstall_command(pkg: dict) -> str:
    """PS: entfernt die Force-Install-Zeile (per ext_id-Prefix) + den
    3rdparty-managed-Key fuer Chrome UND Edge. Extension verschwindet beim
    naechsten Browser-Policy-Refresh."""
    ext_id = pkg.get("ext_id") or ""
    if not _EXT_ID_RE.fullmatch(ext_id):
        raise HTTPException(status_code=500, detail="Paket hat keine gueltige ext_id")
    bases_ps = ",".join(f"'{b}'" for b in _CHROME_POLICY_BASES)
    return f"""
$ErrorActionPreference = 'Continue'
$extId = '{ext_id}'
foreach ($base in @({bases_ps})) {{
  $fl = Join-Path $base 'ExtensionInstallForcelist'
  $props = Get-ItemProperty -Path $fl -ErrorAction SilentlyContinue
  if ($props) {{
    foreach ($p in $props.PSObject.Properties) {{
      if ($p.Name -match '^[0-9]+$' -and $p.Value -like "$extId;*") {{
        Remove-ItemProperty -Path $fl -Name $p.Name -ErrorAction SilentlyContinue
      }}
    }}
  }}
  Remove-Item -Path (Join-Path $base ('3rdparty\\extensions\\' + $extId)) -Recurse -Force -ErrorAction SilentlyContinue
}}
Write-Output "Extension $extId entfernt (Chrome + Edge)"
""".strip()


def _build_winget_downgrade_command(
    winget_id: str,
    version: str,
    *,
    include_scope_machine: bool = True,
    extra_args: str = "",
    display_name: str = "",
    uninstall_override: str = "",
    timeout_s: int = _WINGET_TIMEOUT_DEFAULT_S,
) -> str:
    """Downgrade auf eine gepinnte (aeltere) winget-Version.

    winget kann nicht in-place downgraden ('a newer version is already
    installed'). Wir komponieren daher: erst uninstall der aktuellen Version
    (mit dem bewaehrten ARP/NSIS-Fallback), dann install der Ziel-Version mit
    --force. Erfolg wird ueber den nachgelagerten Re-Scan (installed == pin)
    bestimmt; der Bootstrap-Exit ist der des finalen install-Schritts.
    """
    if not version:
        raise HTTPException(status_code=400, detail="Downgrade braucht eine Ziel-Version (version_pin)")
    uninstall_part = _build_winget_command(
        "uninstall", winget_id,
        extra_args="",
        display_name=display_name,
        uninstall_override=uninstall_override,
        timeout_s=timeout_s,
    )
    install_part = _build_winget_command(
        "install", winget_id, version=version,
        include_scope_machine=include_scope_machine,
        extra_args=extra_args,
        force=True,
        display_name=display_name,
        timeout_s=timeout_s,
    )
    safe_ver = _ps_quote(version[:50])
    return (
        "_sfProgress 'Downgrade Schritt 1/2: aktuelle Version entfernen...'\n"
        + uninstall_part
        + "\nStart-Sleep -Seconds 3\n"
        + f"_sfProgress 'Downgrade Schritt 2/2: gepinnte Version {safe_ver} installieren...'\n"
        + install_part
    )


async def dispatch_downgrade_for_agent(
    agent_id: str,
    hostname: str,
    pkg: dict,
    allow_duplicate: bool = False,
    triggered_by: str | None = None,
    existing_log_id: int | None = None,
) -> dict:
    """Downgrade eines (Agent, Paket)-Pairs auf die gepinnte Version.

    Nur fuer winget + choco mit gesetztem version_pin. winget = uninstall +
    install@pin, choco = install --version=pin --allow-downgrade --force.
    Ergebnis kommt via Callback; ein nachgelagerter Re-Scan aktualisiert den
    State. Dedup wie bei install/uninstall.
    """
    package_name = pkg["name"]
    ptype = pkg.get("type") or "choco"
    pin = (pkg.get("version_pin") or "").strip()
    if ptype not in ("winget", "choco"):
        raise HTTPException(status_code=400, detail="Downgrade nur fuer winget/choco moeglich")
    if not pin:
        raise HTTPException(status_code=400, detail="Paket hat keinen version_pin — Downgrade nicht moeglich")

    # Frischer Aufruf: nur einreihen (siehe dispatch_install_for_agent).
    if existing_log_id is None:
        return await _enqueue_dispatch(
            agent_id, hostname, pkg, "downgrade", triggered_by=triggered_by,
            request={"version_pin": pin},
        )

    if not allow_duplicate:
        existing = await database.has_pending_action(agent_id, package_name)
        if existing:
            raise HTTPException(status_code=409, detail=(
                f"Bereits eine Aktion fuer '{package_name}' auf {hostname} in Arbeit "
                f"(id={existing['id']}, status={existing['status']}, action={existing['action']})."
            ))

    if ptype == "winget":
        _check_winget_id(package_name)
        scope = pkg.get("winget_scope") or "auto"
        include_scope_machine = scope != "user"
        inner_cmd = _build_winget_downgrade_command(
            package_name, pin,
            include_scope_machine=include_scope_machine,
            extra_args=pkg.get("install_args") or "",
            display_name=pkg.get("display_name") or "",
            uninstall_override=(pkg.get("uninstall_cmd") or "").strip(),
            timeout_s=await _winget_timeout_s(pkg),
        )
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        import json as _json
        meta = _json.dumps({"winget_scope": scope, "winget_id": package_name,
                            "version": pin, "downgrade": True})
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="winget", action="downgrade", job_id=job_id, metadata=meta,
            triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "downgrade", "winget", log_id=log_id,
            run_as_user=_winget_run_as_user(package_name, pkg),
        ))
    else:  # choco
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        inner_cmd = _build_choco_command("downgrade", package_name, version=pin)
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="choco", action="downgrade", job_id=job_id,
            triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "downgrade", "choco", log_id=log_id,
        ))

    return {"action": "downgrade", "package_name": package_name, "type": ptype,
            "status": "started", "log_id": log_id, "target_version": pin}


@router.post("/downgrade", response_model=SoftwareResponse)
async def downgrade_package(
    body: SoftwareRequest,
    token: dict = Depends(verify_machine_token),
):
    """Kiosk-getriggertes Downgrade auf die gepinnte Version (nur wenn
    installiert > pin). winget/choco."""
    import winget_catalog as _wc
    agent_id = token["agent_id"]
    hostname = token["hostname"]
    _ag_row = await database.get_agent(agent_id)
    _u = ((_ag_row or {}).get('logged_in_user') or '').strip()
    triggered_by = f"kiosk:{_u}" if _u else "kiosk"

    pkg = await database.get_package(body.package_name)
    if not pkg:
        raise HTTPException(status_code=404, detail="Paket nicht freigegeben")
    ptype = pkg.get("type") or "choco"
    if ptype not in ("winget", "choco"):
        raise HTTPException(status_code=400, detail="Downgrade nur fuer winget/choco")
    pin = (pkg.get("version_pin") or "").strip()
    if not pin:
        raise HTTPException(status_code=400, detail="Paket ist nicht gepinnt")

    if ptype == "winget":
        st = (await database.get_agent_winget_state(agent_id)).get(body.package_name)
    else:
        st = (await database.get_agent_choco_state(agent_id)).get(body.package_name.lower())
    installed = (st or {}).get("installed_version")
    if not installed or not _wc.is_outdated(pin, installed):
        raise HTTPException(
            status_code=400,
            detail=f"Kein Downgrade noetig (installiert={installed}, pin={pin})",
        )

    await _kiosk_guard(agent_id, pkg, "downgrade")
    res = await action_queue.enqueue(
        agent_id, hostname, pkg, "downgrade",
        priority=database.PRIO_INTERACTIVE, triggered_by=triggered_by,
        request={"version_pin": pin},
    )
    return _kiosk_queue_response(pkg, hostname, "downgrade", res)


async def dispatch_install_for_agent(
    agent_id: str,
    hostname: str,
    pkg: dict,
    version_pin: str | None = None,
    workflow_run_id: int | None = None,
    allow_duplicate: bool = False,
    existing_log_id: int | None = None,
    queue_if_offline: bool = False,
    triggered_by: str | None = None,
    force: bool = False,
) -> dict:
    """Spawned einen install (oder upgrade fuer winget) für genau ein
    (Agent, Paket)-Pair und logged in install_log.

    Wird sowohl vom admin per-package-install endpoint als auch vom Profile-
    Apply und Bulk-Install benutzt — der ganze type-dispatch sitzt hier.

    Dedup: wenn fuer dieses (agent, package) bereits ein pending/running
    action_log-Eintrag existiert (jünger als 30 min), wird HTTP 409
    geworfen. Workflow-Aufrufe duerfen das via `allow_duplicate=True`
    umgehen (z.B. fuer expliziten Re-Try).

    Returns ein dict mit Metadaten fuer den Caller (action, package_name).
    """
    package_name = pkg["name"]
    ptype = pkg.get("type") or "choco"

    # Frischer Aufruf (kein Queue-Drain, kein Workflow-Step): nur einreihen.
    # Zugestellt wird ueber action_queue — hoechstens ein Installer-Op pro
    # Agent, DB-erzwungen. version_pin/force reisen im request mit, damit
    # z.B. ein Rollout-Pin beim Warten nicht verloren geht.
    if existing_log_id is None and workflow_run_id is None:
        action = await intended_install_action(
            agent_id, pkg, version_pin=version_pin, force=force,
        )
        return await _enqueue_dispatch(
            agent_id, hostname, pkg, action, triggered_by=triggered_by,
            request={"version_pin": version_pin, "force": bool(force)},
        )

    # Ab hier: Zustellung durch den Queue-Drain (existing_log_id) oder ein
    # Workflow-Step (eigene Orchestrierung).
    if not allow_duplicate:
        existing = await database.has_pending_action(agent_id, package_name)
        if existing:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Bereits eine Aktion fuer '{package_name}' auf {hostname} "
                    f"in Arbeit (id={existing['id']}, status={existing['status']}, "
                    f"action={existing['action']}). Warte bis sie abgeschlossen ist."
                ),
            )

    # workflow_run_id setzt auch triggered_by, wenn nicht explizit gesetzt
    if not triggered_by and workflow_run_id:
        triggered_by = f"workflow:{workflow_run_id}"

    if ptype == "winget":
        _check_winget_id(package_name)
        state = await database.get_agent_winget_state(agent_id)
        st = state.get(package_name)
        # Reinstall (force=True): immer install, nie upgrade. Bei
        # bereits aktueller Version wuerde upgrade als no-op zurueck-
        # kommen — gewollt ist eine echte Re-Installation.
        if force:
            action = "install"
        elif st and st.get("installed_version") and st.get("available_version"):
            action = "upgrade"
        else:
            action = "install"
        ver = version_pin or pkg.get("version_pin")
        scope = pkg.get("winget_scope") or "auto"
        include_scope_machine = scope != "user"
        extra = pkg.get("install_args") or ""
        inner_cmd = _build_winget_command(
            action, package_name, ver,
            include_scope_machine=include_scope_machine,
            extra_args=extra,
            process_check=pkg.get("process_check") or "",
            force=force,
            display_name=pkg.get("display_name") or "",
            timeout_s=await _winget_timeout_s(pkg),
        )
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        import json as _json
        meta = _json.dumps({"winget_scope": scope, "winget_id": package_name, "version": ver})
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="winget", action=action, job_id=job_id, metadata=meta,
            workflow_run_id=workflow_run_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, action, "winget", log_id=log_id,
            run_as_user=_winget_run_as_user(package_name, pkg),
        ))

    elif ptype == "plugin":
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        if not pkg.get("sha256"):
            raise HTTPException(status_code=400, detail="Plugin-Paket ohne Datei")
        inner_cmd = await _build_plugin_install_command(pkg, agent_id)
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="plugin", action="install", job_id=job_id,
            workflow_run_id=workflow_run_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "install", "plugin", log_id=log_id,
        ))
        action = "install"

    elif ptype == "custom":
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        if not pkg.get("sha256"):
            raise HTTPException(status_code=400, detail="Custom-Paket ohne aktive Version")
        inner_cmd = await _build_install_command(pkg, agent_id)
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="custom", action="install", job_id=job_id,
            workflow_run_id=workflow_run_id, triggered_by=triggered_by,
        )
        # run_as_user: per-user MSIs (MSIINSTALLPERUSER=1
        # etc.) muessen im User-Kontext laufen — als SYSTEM kennt msiexec
        # weder den User-Profile-Pfad noch HKCU und stirbt mit 1603.
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "install", "custom", log_id=log_id,
            run_as_user=bool(pkg.get("run_as_user")),
        ))
        action = "install"

    elif ptype == "extension":
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        inner_cmd = await _build_extension_install_command(pkg)
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="extension", action="install", job_id=job_id,
            workflow_run_id=workflow_run_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "install", "extension", log_id=log_id,
        ))
        action = "install"

    else:
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        ver = version_pin or pkg.get("version_pin")
        action = await _choco_action(agent_id, package_name, version_pin=ver, force=force)
        inner_cmd = _build_choco_command(
            action, package_name, version=ver, force=force,
            process_check=pkg.get("process_check") or "",
        )
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="choco", action=action, job_id=job_id,
            workflow_run_id=workflow_run_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, action, "choco", log_id=log_id,
        ))

    return {"action": action, "package_name": package_name, "type": ptype}


async def dispatch_upgrade_for_agent(
    agent_id: str,
    hostname: str,
    pkg: dict,
    version_pin: str | None = None,
    triggered_by: str | None = None,
) -> dict:
    """Spawned eine reine Upgrade-Operation. Fuer winget/choco = upgrade, wenn
    der Scan ein Update meldet (sonst install), fuer custom = install
    mit der aktuellen current_version_id (zaehlt als push-update).

    version_pin: vom Rollout eingefrorene target_version — damit alle Ringe
    dieselbe Version bekommen, egal wie der Catalog inzwischen weitergezogen ist.
    """
    return await dispatch_install_for_agent(
        agent_id, hostname, pkg, version_pin=version_pin,
        triggered_by=triggered_by,
    )


async def dispatch_uninstall_for_agent(
    agent_id: str,
    hostname: str,
    pkg: dict,
    allow_duplicate: bool = False,
    existing_log_id: int | None = None,
    queue_if_offline: bool = False,
    triggered_by: str | None = None,
) -> dict:
    """Spawned uninstall-Aktion fuer ein (Agent, Paket)-Pair.

    Wird vom Profile-Unassign-mit-Uninstall-Pfad und vom existing per-package
    Admin-Uninstall-Endpoint genutzt. Type-dispatch identisch zum Install-Pfad.

    Dedup wie dispatch_install_for_agent — verhindert parallele
    Aktionen fuer das gleiche (agent, package).
    """
    package_name = pkg["name"]
    ptype = pkg.get("type") or "choco"

    # Frischer Aufruf: nur einreihen (siehe dispatch_install_for_agent).
    if existing_log_id is None:
        return await _enqueue_dispatch(
            agent_id, hostname, pkg, "uninstall", triggered_by=triggered_by,
        )

    if not allow_duplicate:
        existing = await database.has_pending_action(agent_id, package_name)
        if existing:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Bereits eine Aktion fuer '{package_name}' auf {hostname} "
                    f"in Arbeit (id={existing['id']}, status={existing['status']}, "
                    f"action={existing['action']})."
                ),
            )

    if queue_if_offline and not existing_log_id:
        qres = await _try_queue_if_offline(
            agent_id, hostname, pkg, "uninstall", triggered_by=triggered_by,
        )
        if qres is not None:
            return {"action": "uninstall", "package_name": package_name,
                    "type": ptype, **qres}

    if ptype == "winget":
        _check_winget_id(package_name)
        inner_cmd = _build_winget_command(
            "uninstall", package_name,
            extra_args=pkg.get("install_args") or "",
            display_name=pkg.get("display_name") or "",
            uninstall_override=(pkg.get("uninstall_cmd") or "").strip(),
            timeout_s=await _winget_timeout_s(pkg),
        )
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="winget", action="uninstall", job_id=job_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "uninstall", "winget", log_id=log_id,
            run_as_user=_winget_run_as_user(package_name, pkg),
        ))

    elif ptype == "plugin":
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        inner_cmd = _build_plugin_uninstall_command(pkg)
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="plugin", action="uninstall", job_id=job_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "uninstall", "plugin", log_id=log_id,
        ))

    elif ptype == "custom":
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        uninstall_cmd = (pkg.get("uninstall_cmd") or "").strip()
        if not uninstall_cmd:
            raise HTTPException(
                status_code=400,
                detail=f"Paket {package_name!r} hat keinen Uninstall-Command hinterlegt",
            )
        inner_cmd = _build_uninstall_command(
            uninstall_cmd,
            timeout_s=(pkg.get("uninstall_timeout")
                       or pkg.get("install_timeout") or 120),
            detection_name=pkg.get("detection_name") or pkg.get("display_name") or "",
        )
        job_id = _generate_job_id()
        ps_cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="custom", action="uninstall", job_id=job_id, triggered_by=triggered_by,
        )
        # run_as_user analog zum Install: per-user MSIs muessen auch im
        # User-Kontext deinstalliert werden, sonst findet msiexec den
        # HKCU-Eintrag nicht.
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            ps_cmd, "uninstall", "custom", log_id=log_id,
            run_as_user=bool(pkg.get("run_as_user")),
        ))

    elif ptype == "extension":
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        inner_cmd = _build_extension_uninstall_command(pkg)
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="extension", action="uninstall", job_id=job_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "uninstall", "extension", log_id=log_id,
        ))

    else:
        if not _is_safe_package_name(package_name):
            raise HTTPException(status_code=400, detail="Ungültiger Paketname")
        inner_cmd = _build_choco_command("uninstall", package_name)
        job_id = _generate_job_id()
        cmd = await _build_script_and_bootstrap(inner_cmd, job_id)
        log_id = await _register_or_reuse_log(
            existing_log_id, agent_id=agent_id, hostname=hostname,
            package_name=package_name, display_name=pkg["display_name"],
            pkg_type="choco", action="uninstall", job_id=job_id, triggered_by=triggered_by,
        )
        _spawn_bg(_deliver_command_bg(
            agent_id, hostname, package_name, pkg["display_name"],
            cmd, "uninstall", "choco", log_id=log_id,
        ))
    return {"action": "uninstall", "package_name": package_name, "type": ptype}


# ── Callback Pattern + Script Delivery ───────────────────────────────────────
# Agent laed Script per HTTP vom Proxy, fuehrt es aus, meldet Ergebnis per
# Callback zurueck. Eliminiert NATS-Timeout und Script-Size-Limit komplett.

import os as _os

_SCRIPTS_DIR = _os.path.join(_os.path.dirname(_os.path.dirname(__file__)), "data", "scripts")


_CALLBACK_OUTPUT_MAX = 512 * 1024
_CALLBACK_OUTPUT_HEAD = 64 * 1024


class CallbackPayload(BaseModel):
    exit_code: int = 0
    output: str = ""
    success: bool | str = True  # True/False oder "skipped"
    final: bool = True  # False = Progress-Update, True = Endergebnis

    @field_validator("output", mode="before")
    @classmethod
    def _clip_output(cls, v):
        # Sehr lange Installer-Logs kappen: Anfang + Ende behalten (Fehler
        # stehen meist am Ende, die Soft-Error-Erkennung braucht beides).
        if v is None:
            return ""
        if isinstance(v, str) and len(v) > _CALLBACK_OUTPUT_MAX:
            tail = _CALLBACK_OUTPUT_MAX - _CALLBACK_OUTPUT_HEAD
            return (v[:_CALLBACK_OUTPUT_HEAD]
                    + "\n[... Ausgabe gekuerzt ...]\n" + v[-tail:])
        return v


@router.post("/callback/{job_id}")
async def receive_callback(job_id: str, body: CallbackPayload):
    """Agent meldet Ergebnis oder Fortschritt einer Aktion.
    job_id (256 bit random) dient als Auth.
    final=False: Progress-Update (stdout aktualisieren, Status bleibt running).
    final=True: Endergebnis (action_log abschliessen)."""
    if not re.fullmatch(r"[a-f0-9]{64}", job_id):
        raise HTTPException(status_code=400, detail="Invalid job_id")
    entry = await database.get_action_log_by_job_id(job_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Unknown job_id")
    if entry["status"] not in ("pending", "running"):
        return {"ok": True, "duplicate": True}

    if not body.final:
        # Progress-Update: nur stdout aktualisieren
        await database.update_action_log_output(entry["id"], body.output or "")
        return {"ok": True, "progress": True}

    # Final: action_log abschliessen
    if body.success == "skipped" or body.success == "Skipped":
        status = "skipped"
    elif body.success:
        status = "success"
    else:
        status = "error"
    error_summary = None
    if not body.success:
        lines = (body.output or "").strip().splitlines()
        error_summary = "\n".join(lines[-5:])[:500] if lines else "Unbekannter Fehler"
    elif status == "skipped":
        # Script schreibt den Grund als 'Uebersprungen: ...'
        skip = [ln.strip() for ln in (body.output or "").splitlines()
                if ln.strip().lower().startswith("uebersprungen")]
        error_summary = skip[-1][:300] if skip else None

    await database.complete_action_log(
        entry["id"], status,
        exit_code=body.exit_code,
        error_summary=error_summary,
        stdout=body.output or None,
    )

    # ── Exit-Code Klassifikation ─────────────────────────────────────
    pkg_type = entry["pkg_type"]
    ec = body.exit_code
    if status == "success" and ec and ec != 0:
        if pkg_type == "choco" and ec not in _CHOCO_SUCCESS_CODES:
            status = "error"
            error_summary = _with_output_lines(body.output, f"choco beendete mit ExitCode {ec}")
        elif (pkg_type == "winget" and ec == _WINGET_NO_INSTALLED_PACKAGE
              and entry["action"] in ("install", "reinstall", "downgrade")
              and "already installed" not in (body.output or "").lower()):
            # 0x8A150014 heisst bei install "kein Paket gefunden" (ID nicht in
            # der Quelle) — kein Erfolg. Nur bei uninstall/upgrade bedeutet
            # derselbe Code "nicht installiert", das behandeln die Retry-Pfade.
            status = "error"
            error_summary = _with_output_lines(
                body.output, f"winget fand das Paket nicht in der Quelle (ExitCode {ec})")
        elif (pkg_type == "winget" and ec == _WINGET_NO_INSTALLED_PACKAGE
              and entry["action"] in ("upgrade", "uninstall")
              and "for upgrade" not in (body.output or "").lower()):
            # „Kein installiertes Paket gefunden" ist bei upgrade/uninstall nie
            # ein Erfolg (ist ein Programm wirklich weg, meldet der Uninstall-
            # Pfad das selbst mit Exit 0). Nach Exit-Code statt nach Text, weil
            # winget im Benutzerkontext deutsch ausgibt — der Text-Treffer
            # griff dort nicht und der Retry landete als „Erfolg" im Log.
            # Die Retry-Pfade weiter unten haengen an status == "error".
            import json as _json
            try:
                _is_retry = bool(_json.loads(entry.get("metadata") or "{}").get("is_retry"))
            except Exception:
                _is_retry = False
            status = "error"
            error_summary = _with_output_lines(
                body.output,
                "winget findet das Paket auch im Benutzerkontext nicht als installiert"
                if _is_retry else
                "winget findet das Paket nicht als installiert (vermutlich per-user "
                "Install, den SYSTEM nicht sieht)")
        elif pkg_type == "winget" and "softshelf_system_profile:" in (body.output or "").lower():
            status = "error"
            error_summary = _with_output_lines(
                body.output,
                "Das Programm ist nur im Profil des SYSTEM-Kontos installiert und fuer "
                "Benutzer nicht nutzbar. Deinstallieren und neu installieren.")
        elif pkg_type == "winget" and ec not in _WINGET_SUCCESS_CODES:
            status = "error"
            error_summary = _with_output_lines(body.output, f"winget beendete mit ExitCode {ec}")
        elif pkg_type == "custom" and ec not in _CUSTOM_SUCCESS_CODES:
            # Abweichender Exit-Code, aber Post-Verify findet das Produkt:
            # - Produkt war VORHER nicht da → Installation hat gegriffen
            # - 129 = manche Hersteller-Setups: "erfolgreich, Neustart
            #   erforderlich" (Reboot-Manager plant OnReboot-Arbeit)
            # - 1603 bei schon installiertem Produkt (MSI already-installed)
            #   nur, wenn danach eine andere Version dasteht oder die
            #   Zielversion — sonst findet Post-Verify bloss die alte
            #   Version eines gescheiterten Updates.
            out = body.output or ""
            verified = "Post-Verify: OK" in out
            was_installed = "Pre-Check: Bereits installiert" in out
            ok = False
            if verified and not was_installed:
                ok = True
            elif verified and ec in (1603, 129):
                m_pre = re.search(r"Pre-Check: Bereits installiert \(Version: ([^)\r\n]*)\)", out)
                m_post = re.search(r"Post-Verify: OK \(Version: ([^)\r\n]*)\)", out)
                pre_v = (m_pre.group(1).strip() if m_pre else "")
                post_v = (m_post.group(1).strip() if m_post else "")
                changed = bool(post_v) and pre_v != post_v
                target_v = ""
                try:
                    cur_ver = await database.get_current_package_version(entry["package_name"])
                    target_v = ((cur_ver or {}).get("version_label") or "").strip()
                except Exception:
                    pass
                import winget_catalog as _wcat
                at_target = bool(post_v and target_v
                                 and _wcat.versions_equivalent(post_v, target_v))
                ok = ec == 129 or changed or at_target
            if ok:
                pass  # success bleibt
            else:
                status = "error"
                error_summary = f"Installer beendete mit ExitCode {ec}"
        elif pkg_type == "plugin" and ec != 0:
            status = "error"
            error_summary = f"Plugin-Install beendete mit ExitCode {ec}"
        elif pkg_type == "extension" and ec != 0:
            status = "error"
            error_summary = f"Extension-Policy beendete mit ExitCode {ec}"
        elif pkg_type == "script" and ec != 0:
            status = "error"
            error_summary = f"Script beendete mit ExitCode {ec}"
        elif pkg_type == "client_update" and ec != 0:
            status = "error"
            error_summary = f"Setup beendete mit ExitCode {ec}"
        if status == "error":
            await database.complete_action_log(
                entry["id"], "error", exit_code=ec,
                error_summary=error_summary, stdout=body.output or None,
            )

    # ── Soft-Error-Detection ──────────────────────────────────────────
    soft_err = None
    if status == "success" and pkg_type == "choco":
        soft_err = _detect_choco_soft_error(body.output or "", ec)
    elif status == "success" and pkg_type == "winget":
        soft_err = _detect_winget_soft_error(body.output or "")
    elif pkg_type == "plugin":
        # Plugin-Soft-Errors auch bei status=='error' pruefen, damit der
        # User den richtigen Toast bekommt (Process-Check / Host fehlt).
        det = _detect_plugin_soft_error(body.output or "")
        if det:
            soft_err = det
    if soft_err:
        status = "error"
        error_summary = soft_err
        await database.complete_action_log(
            entry["id"], "error",
            exit_code=body.exit_code, error_summary=soft_err,
            stdout=body.output or None,
        )

    # ── Error-Banner in scan_meta ──────────────────────────────────
    # Auch harte Fehler (success=False, Exit-Code-Reklassifikation) muessen
    # einen Banner erzeugen — sonst ist das Fehler-Gate vom Rollout-Auto-
    # Advance blind und der Admin sieht nur Soft-Errors.
    try:
        await database.upsert_action_result(
            entry["agent_id"], entry["package_name"],
            (soft_err or error_summary or "Aktion fehlgeschlagen")
            if status == "error" else None,
            full_output=body.output or "(kein Output)", action=entry["action"],
        )
    except Exception as e:
        logger.warning("upsert_action_result in callback: %s", e)

    # ── Installation-Tracking ──────────────────────────────────────
    # Am FINALEN status haengen, nicht an body.success: die Wrapper-Skripte
    # werfen nie, harte Fehler kommen als success=True + non-zero ExitCode
    # an und werden oben erst reklassifiziert.
    # Tray-Update ist kein Whitelist-Paket → nichts in agent_installations
    if status == "success" and pkg_type != "client_update":
        if entry["action"] in ("install", "upgrade"):
            # current_version_id aus Paket holen damit Update-Tracking funktioniert
            # Plus: sha256 fuer Plugin-Update-Detection (kein package_versions
            # fuer Plugins, deshalb mappen wir per Hash).
            version_id = None
            installed_sha = None
            try:
                pkg = await database.get_package(entry["package_name"])
                if pkg:
                    version_id = pkg.get("current_version_id")
                    if pkg.get("type") == "plugin":
                        installed_sha = pkg.get("sha256")
                    elif pkg.get("type") == "extension":
                        # ausgerollte ext_version im installed_sha-Feld merken
                        # → Kiosk/Verteilung erkennen installiert + outdated.
                        installed_sha = pkg.get("ext_version")
            except Exception:
                pass
            await database.set_agent_installation(
                entry["agent_id"], entry["package_name"], version_id,
                installed_sha=installed_sha,
            )
        elif entry["action"] == "uninstall":
            await database.delete_agent_installation(
                entry["agent_id"], entry["package_name"]
            )

    # Wenn ein Retry dispatched wird (choco .install / winget per-user),
    # soll der Workflow NICHT auf den ersten Fehler advancen — sonst wird
    # der Run als failed markiert obwohl der Retry noch laeuft. Der Retry-
    # Callback advanced dann selbst (haengt am gleichen workflow_run_id).
    retry_scheduled = False

    # ── Choco .install Retry ───────────────────────────────────────
    if (status == "error"
        and pkg_type == "choco"
        and entry["action"] == "uninstall"
        and "is not installed" in (body.output or "").lower()
        and not entry["package_name"].endswith(".install")):
        retry_name = entry["package_name"] + ".install"
        if _CHOCO_NAME_RE.fullmatch(retry_name):
            logger.info("choco .install retry: %s auf %s", retry_name, entry["hostname"])
            inner_cmd = _build_choco_command("uninstall", retry_name)
            retry_job = _generate_job_id()
            retry_cmd = await _build_script_and_bootstrap(inner_cmd, retry_job)
            retry_lid = await database.create_action_log(
                entry["agent_id"], entry["hostname"], retry_name,
                entry["display_name"], "choco", "uninstall", job_id=retry_job,
                workflow_run_id=entry.get("workflow_run_id"),
                triggered_by=entry.get("triggered_by"),
            )
            _spawn_bg(_deliver_command_bg(
                entry["agent_id"], entry["hostname"], retry_name,
                entry["display_name"], retry_cmd, "uninstall", "choco",
                log_id=retry_lid,
            ))
            retry_scheduled = True

    # ── Winget per-user Retry ──────────────────────────────────────
    if (status == "error"
        and pkg_type == "winget"
        and body.exit_code == _WINGET_NO_APPLICABLE_INSTALLER
        and entry["action"] in ("install", "upgrade", "downgrade")):
        import json as _json
        meta = {}
        try:
            meta = _json.loads(entry.get("metadata") or "{}")
        except Exception:
            pass
        if meta.get("winget_scope") == "auto" and not meta.get("is_retry"):
            winget_id = meta.get("winget_id", entry["package_name"])
            ver = meta.get("version")
            logger.info("winget per-user retry: %s auf %s", winget_id, entry["hostname"])
            # extra_args aus pkg-Setting nachladen (auch im Retry-Pfad)
            retry_pkg = await database.get_package(winget_id)
            if entry["action"] == "downgrade":
                # Ganze Downgrade-Sequenz (uninstall+install@pin) im User-Kontext
                # neu bauen — der SYSTEM-Versuch fand die per-user-App nicht.
                inner_cmd = _build_winget_downgrade_command(
                    winget_id, ver, include_scope_machine=False,
                    extra_args=(retry_pkg or {}).get("install_args") or "",
                    display_name=(retry_pkg or {}).get("display_name") or "",
                    uninstall_override=((retry_pkg or {}).get("uninstall_cmd") or "").strip(),
                    timeout_s=await _winget_timeout_s(retry_pkg),
                )
            else:
                inner_cmd = _build_winget_command(
                    entry["action"], winget_id, ver, include_scope_machine=False,
                    extra_args=(retry_pkg or {}).get("install_args") or "",
                    process_check=(retry_pkg or {}).get("process_check") or "",
                    display_name=entry.get("display_name") or "",
                    timeout_s=await _winget_timeout_s(retry_pkg),
                )
            retry_job = _generate_job_id()
            retry_cmd = await _build_script_and_bootstrap(inner_cmd, retry_job)
            retry_meta = _json.dumps({"winget_scope": "user", "winget_id": winget_id,
                                      "version": ver, "is_retry": True})
            retry_lid = await database.create_action_log(
                entry["agent_id"], entry["hostname"], entry["package_name"],
                entry["display_name"], "winget", entry["action"],
                job_id=retry_job, metadata=retry_meta,
                workflow_run_id=entry.get("workflow_run_id"),
                triggered_by=entry.get("triggered_by"),
            )
            try:
                await get_rmm_client().run_command(
                    entry["agent_id"], retry_cmd,
                    shell="powershell", timeout=60, run_as_user=True,
                )
                await database.update_action_log_status(retry_lid, "running")
                retry_scheduled = True
                logger.info("winget per-user retry delivered: %s", winget_id)
            except httpx.ReadTimeout:
                # Wie im Hauptpfad: Antwort kam nicht rechtzeitig, der Befehl
                # ist aber in aller Regel raus — der Callback des Retrys folgt.
                await database.update_action_log_status(retry_lid, "running")
                retry_scheduled = True
                logger.info("winget per-user retry delivered (async): %s", winget_id)
            except Exception as e:
                logger.warning("winget per-user retry failed: %s", e)
                await database.complete_action_log(retry_lid, "error", error_summary=str(e)[:300])

    # ── Winget per-user Uninstall Retry ────────────────────────────
    # Per-user installierte Pakete (Install lief erst nach dem per-user-
    # Retry durch) sieht winget unter SYSTEM nicht — die
    # Deinstallation endet mit „kein installiertes Paket gefunden". Einmal im
    # Kontext des angemeldeten Users wiederholen, wo winget dessen HKCU sieht.
    # Nicht, wenn schon der erste Versuch im User-Kontext lief.
    if (status == "error"
        and pkg_type == "winget"
        and body.exit_code == _WINGET_NO_INSTALLED_PACKAGE
        and entry["action"] == "uninstall"):
        import json as _json
        meta = {}
        try:
            meta = _json.loads(entry.get("metadata") or "{}")
        except Exception:
            pass
        winget_id = meta.get("winget_id", entry["package_name"])
        retry_pkg = await database.get_package(winget_id)
        if not meta.get("is_retry") and not _winget_run_as_user(winget_id, retry_pkg):
            logger.info("winget per-user uninstall retry: %s auf %s", winget_id, entry["hostname"])
            inner_cmd = _build_winget_command(
                "uninstall", winget_id,
                extra_args=(retry_pkg or {}).get("install_args") or "",
                display_name=(retry_pkg or {}).get("display_name") or entry.get("display_name") or "",
                uninstall_override=((retry_pkg or {}).get("uninstall_cmd") or "").strip(),
                timeout_s=await _winget_timeout_s(retry_pkg),
            )
            retry_job = _generate_job_id()
            retry_cmd = await _build_script_and_bootstrap(inner_cmd, retry_job)
            retry_meta = _json.dumps({"winget_scope": "user", "winget_id": winget_id, "is_retry": True})
            retry_lid = await database.create_action_log(
                entry["agent_id"], entry["hostname"], entry["package_name"],
                entry["display_name"], "winget", "uninstall",
                job_id=retry_job, metadata=retry_meta,
                workflow_run_id=entry.get("workflow_run_id"),
                triggered_by=entry.get("triggered_by"),
            )
            try:
                await get_rmm_client().run_command(
                    entry["agent_id"], retry_cmd,
                    shell="powershell", timeout=60, run_as_user=True,
                )
                await database.update_action_log_status(retry_lid, "running")
                retry_scheduled = True
                logger.info("winget per-user uninstall retry delivered: %s", winget_id)
            except httpx.ReadTimeout:
                await database.update_action_log_status(retry_lid, "running")
                retry_scheduled = True
                logger.info("winget per-user uninstall retry delivered (async): %s", winget_id)
            except Exception as e:
                logger.warning("winget per-user uninstall retry failed: %s", e)
                await database.complete_action_log(retry_lid, "error", error_summary=str(e)[:300])

    # ── Winget per-user Upgrade Retry ──────────────────────────────
    # Wie bei der Deinstallation: ein pro Benutzer installiertes Programm
    # (Bitwarden, Python, Miro …) sieht winget unter SYSTEM nicht — das Update
    # endet mit „kein installiertes Paket gefunden". Einmal im Kontext des
    # angemeldeten Users wiederholen. Nicht, wenn schon der erste Versuch dort lief.
    if (status == "error"
        and pkg_type == "winget"
        and entry["action"] == "upgrade"
        and not retry_scheduled
        and body.exit_code == _WINGET_NO_INSTALLED_PACKAGE):
        import json as _json
        meta = {}
        try:
            meta = _json.loads(entry.get("metadata") or "{}")
        except Exception:
            pass
        winget_id = meta.get("winget_id", entry["package_name"])
        retry_pkg = await database.get_package(winget_id)
        if (not meta.get("is_retry") and meta.get("winget_scope") != "user"
                and not _winget_run_as_user(winget_id, retry_pkg)):
            logger.info("winget per-user upgrade retry: %s auf %s", winget_id, entry["hostname"])
            inner_cmd = _build_winget_command(
                "upgrade", winget_id, meta.get("version"), include_scope_machine=False,
                extra_args=(retry_pkg or {}).get("install_args") or "",
                process_check=(retry_pkg or {}).get("process_check") or "",
                display_name=entry.get("display_name") or "",
                timeout_s=await _winget_timeout_s(retry_pkg),
            )
            retry_job = _generate_job_id()
            retry_cmd = await _build_script_and_bootstrap(inner_cmd, retry_job)
            retry_meta = _json.dumps({**meta, "winget_id": winget_id, "winget_scope": "user", "is_retry": True})
            retry_lid = await database.create_action_log(
                entry["agent_id"], entry["hostname"], entry["package_name"],
                entry["display_name"], "winget", "upgrade",
                job_id=retry_job, metadata=retry_meta,
                workflow_run_id=entry.get("workflow_run_id"),
                triggered_by=entry.get("triggered_by"),
            )
            _spawn_bg(_deliver_command_bg(
                entry["agent_id"], entry["hostname"], entry["package_name"],
                entry["display_name"], retry_cmd, "upgrade", "winget",
                log_id=retry_lid, run_as_user=True,
            ))
            retry_scheduled = True

    # ── Winget-Upgrade „passt nicht zu diesem System" ──────────────
    # winget lehnt ein vorhandenes Update ab („does not apply to your system or
    # requirements", Exit -1978335189). Belegt sind zwei Ursachen (2026-11-30):
    # `--scope machine` verwirft Installer, deren Manifest keine Scope mehr nennt
    # (draw.io 32.7.4), und winget haelt die Sprache der installierten Version
    # fest (deutsches MSI, Manifest nur en-US: Parallels Client 22.0).
    # Stufe 1: ohne --scope machine, Stufe 2: zusaetzlich --locale en-US.
    # Scheitert auch die, bekommt der Rechner diese Version nicht mehr
    # angeboten, bis eine neuere erscheint (winget_not_applicable).
    if (status == "error"
        and pkg_type == "winget"
        and entry["action"] == "upgrade"
        and not retry_scheduled
        and _WINGET_NOT_APPLICABLE_HINT in (body.output or "").lower()):
        import json as _json
        meta = {}
        try:
            meta = _json.loads(entry.get("metadata") or "{}")
        except Exception:
            pass
        winget_id = meta.get("winget_id", entry["package_name"])
        stage = int(meta.get("na_stage") or 0)
        if stage < 2:
            retry_pkg = await database.get_package(winget_id)
            as_user = meta.get("winget_scope") == "user" or _winget_run_as_user(winget_id, retry_pkg)
            logger.info("winget upgrade nicht anwendbar, Retry %d: %s auf %s",
                        stage + 1, winget_id, entry["hostname"])
            inner_cmd = _build_winget_command(
                "upgrade", winget_id, meta.get("version"), include_scope_machine=False,
                extra_args=(retry_pkg or {}).get("install_args") or "",
                process_check=(retry_pkg or {}).get("process_check") or "",
                display_name=entry.get("display_name") or "",
                timeout_s=await _winget_timeout_s(retry_pkg),
                locale=_WINGET_RETRY_LOCALE if stage == 1 else None,
            )
            retry_job = _generate_job_id()
            retry_cmd = await _build_script_and_bootstrap(inner_cmd, retry_job)
            retry_meta = _json.dumps({**meta, "winget_id": winget_id, "na_stage": stage + 1})
            retry_lid = await database.create_action_log(
                entry["agent_id"], entry["hostname"], entry["package_name"],
                entry["display_name"], "winget", "upgrade",
                job_id=retry_job, metadata=retry_meta,
                workflow_run_id=entry.get("workflow_run_id"),
                triggered_by=entry.get("triggered_by"),
            )
            _spawn_bg(_deliver_command_bg(
                entry["agent_id"], entry["hostname"], entry["package_name"],
                entry["display_name"], retry_cmd, "upgrade", "winget",
                log_id=retry_lid, run_as_user=as_user,
            ))
            retry_scheduled = True
        else:
            held = await database.mark_winget_not_applicable(entry["agent_id"], winget_id)
            if held:
                error_summary = (
                    f"{error_summary or 'Update nicht anwendbar.'} Version {held} wird diesem "
                    f"Rechner nicht mehr angeboten, bis eine neuere erscheint."
                )
                await database.complete_action_log(
                    entry["id"], "error", exit_code=body.exit_code,
                    error_summary=error_summary, stdout=body.output or None,
                )
                logger.info("winget %s %s auf %s als nicht anwendbar gemerkt",
                            winget_id, held, entry["hostname"])

    # ── Winget-Upgrade mit anderer Installer-Technologie ───────────
    # Das Manifest der neuen Version nennt einen anderen Installer-Typ als die
    # installierte (Exit -1978335090, „install technology is different").
    # winget verlangt Deinstallieren und Neuinstallieren - das ist kein sicherer
    # Automatismus: steht die neue Version etwa als „portable" im Katalog,
    # die installierte als „exe", legte eine Neuinstallation nur den Installer
    # als portables Programm ab und das Programm waere weg. Kein Retry: der
    # Rechner bekommt diese Version nicht mehr angeboten, bis eine neuere
    # erscheint (winget_not_applicable, wie bei „passt nicht zu diesem System").
    if (status == "error"
        and pkg_type == "winget"
        and entry["action"] == "upgrade"
        and not retry_scheduled
        and (body.exit_code == _WINGET_INSTALL_TECH_MISMATCH
             or _WINGET_TECH_MISMATCH_HINT in (body.output or "").lower())):
        import json as _json
        meta = {}
        try:
            meta = _json.loads(entry.get("metadata") or "{}")
        except Exception:
            pass
        winget_id = meta.get("winget_id", entry["package_name"])
        held = await database.mark_winget_not_applicable(entry["agent_id"], winget_id)
        if held:
            error_summary = (
                f"{error_summary or 'Update mit anderer Installer-Technologie.'} Version {held} "
                f"wird diesem Rechner nicht mehr angeboten, bis eine neuere erscheint."
            )
            await database.complete_action_log(
                entry["id"], "error", exit_code=body.exit_code,
                error_summary=error_summary, stdout=body.output or None,
            )
            logger.info("winget %s %s auf %s: andere Installer-Technologie, als nicht anwendbar gemerkt",
                        winget_id, held, entry["hostname"])

    # Ein Versuch, dem ein Retry folgt, ist noch kein Fehler: als
    # „erneut versucht" ablegen (der Kiosk-Verlauf blendet ihn aus, das
    # Admin-Protokoll zeigt ihn neutral) und den Fehler-Banner wieder
    # loeschen. Als Fehler erscheint erst der Retry, wenn auch er scheitert.
    if retry_scheduled:
        await database.complete_action_log(
            entry["id"], _STATUS_RETRIED, exit_code=body.exit_code,
            error_summary=error_summary, stdout=body.output or None,
        )
        try:
            await database.upsert_action_result(
                entry["agent_id"], entry["package_name"], None,
                full_output=body.output or "(kein Output)", action=entry["action"],
            )
        except Exception as e:
            logger.warning("upsert_action_result nach Retry: %s", e)
        status = _STATUS_RETRIED

    # Script-File aufraumen
    script_path = _os.path.join(_SCRIPTS_DIR, f"{job_id}.ps1")
    try:
        _os.remove(script_path)
    except OSError:
        pass

    logger.info(
        "callback %s: %s %s auf %s (exit=%s)",
        status, entry["action"], entry["display_name"],
        entry["hostname"], body.exit_code,
    )

    # ── Workflow advancement ────────────────────────────────────────
    # VOR dem Re-Scan: advance darf nicht hinter einem minutenlangen
    # Tactical-Roundtrip haengen (Agent-POST hat nur 10s Timeout — wenn
    # die Middleware den Request bei Client-Disconnect cancelt, ginge
    # das advance sonst verloren).
    if entry.get("workflow_run_id") and not retry_scheduled:
        try:
            import workflow_engine
            await workflow_engine.advance(
                entry["workflow_run_id"], entry["id"], status
            )
        except Exception:
            logger.exception("workflow advance failed for run %s", entry.get("workflow_run_id"))

    # ── Warteschlange: Naechsten sofort starten ────────────────────
    # Bewusst NACH den Retries: ein soeben angelegter Retry belegt den
    # Installer-Slot und laeuft damit vor dem naechsten Wartenden.
    action_queue.kick_soon(entry["agent_id"])

    # ── Targeted Re-Scan (fire-and-forget) ─────────────────────────
    # Nicht inline: blockiert sonst den Callback-Response bis zu 120s
    # und frisst Slots des Tactical-Semaphors bei Bulk-Aktionen.
    _spawn_bg(_post_callback_rescan(entry["agent_id"], pkg_type))

    return {"ok": True}


async def _post_callback_rescan(agent_id: str, pkg_type: str):
    """Targeted Re-Scan nach finalem Callback, laeuft als Background-Task."""
    try:
        if pkg_type == "winget":
            await winget_scanner.scan_agent(agent_id)
        elif pkg_type == "choco":
            await choco_scanner.scan_agent(agent_id)
    except Exception as e:
        logger.warning("post-callback rescan failed for %s: %s", agent_id, e)


@router.api_route("/script/{job_id}", methods=["GET", "HEAD"])
async def serve_script(job_id: str):
    """Liefert ein generiertes PS-Script aus. job_id ist Auth (256 bit)."""
    if not re.fullmatch(r"[a-f0-9]{64}", job_id):
        raise HTTPException(status_code=400, detail="Invalid job_id")
    script_path = _os.path.join(_SCRIPTS_DIR, f"{job_id}.ps1")
    if not _os.path.isfile(script_path):
        raise HTTPException(status_code=404, detail="Script not found")
    from fastapi.responses import FileResponse
    return FileResponse(script_path, media_type="text/plain; charset=utf-8")


def _generate_job_id() -> str:
    return _secrets.token_hex(32)


async def _build_script_and_bootstrap(inner_script: str, job_id: str, skip_final_callback: bool = False) -> str:
    """Speichert ein PS-Script als Datei und returned den Bootstrap-Command
    (~200 Bytes) der das Script per HTTP laed und ausfuehrt.

    Das Script enthaelt:
    - Progress-Callbacks nach jedem Schritt (live Output im Admin-UI)
    - Finalen Callback mit Ergebnis
    - Cleanup des temp Files
    """
    _os.makedirs(_SCRIPTS_DIR, exist_ok=True)
    base = await _public_proxy_url()
    callback_url = f"{base}/api/v1/callback/{job_id}"
    script_url = f"{base}/api/v1/script/{job_id}"

    # Script-Header mit Progress-Funktion
    header = (
        "$ErrorActionPreference = 'Continue'\n"
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12\n"
        "$_sfOutput = [System.Collections.Generic.List[string]]::new()\n"
        "$_sfCallbackUrl = '" + _ps_quote(callback_url) + "'\n"
        "$_sfExitCode = 0\n"
        "$_sfSuccess = $true\n"
        "function _sfPost($url, $data) {\n"
        "    $req = [Net.HttpWebRequest]::Create($url)\n"
        "    $req.Method = 'POST'\n"
        "    $req.ContentType = 'application/json'\n"
        "    $req.Timeout = 10000\n"
        "    $req.Proxy = [Net.GlobalProxySelection]::GetEmptyWebProxy()\n"
        "    $bytes = [Text.Encoding]::UTF8.GetBytes($data)\n"
        "    $req.ContentLength = $bytes.Length\n"
        "    $s = $req.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()\n"
        "    $req.GetResponse().Close()\n"
        "}\n"
        "function _sfPostReliable($url, $data) {\n"
        "    $delays = @(0, 3, 10, 30)\n"
        "    foreach ($d in $delays) {\n"
        "        if ($d -gt 0) { Start-Sleep -Seconds $d }\n"
        "        try { _sfPost $url $data; return } catch {}\n"
        "    }\n"
        "    Write-Output 'WARNUNG: Callback konnte nicht gesendet werden'\n"
        "}\n"
        "function _sfProgress($msg) {\n"
        "    $_sfOutput.Add($msg); Write-Output $msg\n"
        "    $body = @{output=($_sfOutput -join \"`n\"); final=$false} | ConvertTo-Json -Compress\n"
        "    try { _sfPost $_sfCallbackUrl $body } catch {}\n"
        "}\n"
        "function _sfDownload($url, $dest) {\n"
        "    $wc = New-Object Net.WebClient\n"
        "    $wc.Proxy = [Net.GlobalProxySelection]::GetEmptyWebProxy()\n"
        "    try { $wc.DownloadFile($url, $dest) }\n"
        "    catch {\n"
        "        _sfProgress \"WebClient fehlgeschlagen, versuche BITS...\"\n"
        "        Start-BitsTransfer -Source $url -Destination $dest -Priority Foreground\n"
        "    }\n"
        "}\n"
        # Geladene Dateien gegen die Soll-Pruefsumme pruefen, bevor sie als
        # SYSTEM laufen (Schutz gegen Austausch auf dem Weg, z. B. bei http://).
        "function _sfVerify($path, $want) {\n"
        "    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash\n"
        "    if ($got -ne $want) {\n"
        "        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue\n"
        "        throw \"Pruefsumme der Datei stimmt nicht (erwartet $want, erhalten $got)\"\n"
        "    }\n"
        "}\n"
        "\n"
        "_sfProgress 'Command gestartet'\n"
        "try {\n"
        + _PS_SECURE_WORKDIR +
        # Dot-gesourcter Block: ein 'return' im inneren Skript (Prozess-Check,
        # Plugin-Host fehlt) beendet nur diesen Block statt des ganzen Skripts,
        # der finale Callback laeuft trotzdem. Variablen bleiben im Skript-Scope.
        ". {\n"
    )

    # Script-Footer mit finalem Callback (exponential backoff)
    footer = (
        "\n"
        "}\n"
        "} catch {\n"
        # WICHTIG: $_sfSuccess kann $true (Bool) oder 'skipped' (String) sein.
        # `$true -ne 'skipped'` coerce't 'skipped' zu Bool → $true -ne $true → $false,
        # d.h. der Reset waere nie passiert und der Server haette Erfolg gemeldet
        # obwohl wir gerade ge-catch't haben. Mit explicit Cast nach String klappt's.
        "    if ([string]$_sfSuccess -ne 'skipped') { $_sfExitCode = 1; $_sfSuccess = $false }\n"
        "    $_sfOutput.Add(\"FEHLER: $($_.Exception.Message)\")\n"
        "}\n"
        "\n"
        "if ($LASTEXITCODE) { $_sfExitCode = $LASTEXITCODE }\n"
        "\n"
        "_sfProgress 'Sende Ergebnis...'\n"
        "$_sfBody = @{\n"
        "    exit_code = $_sfExitCode\n"
        "    output    = ($_sfOutput -join \"`n\")\n"
        "    success   = $_sfSuccess\n"
        "    final     = $true\n"
        "} | ConvertTo-Json -Compress\n"
        "_sfPostReliable $_sfCallbackUrl $_sfBody\n"
        "# Self-cleanup\n"
        "try { Remove-Item $PSCommandPath -Force -ErrorAction SilentlyContinue } catch {}\n"
    )

    # Script speichern
    if skip_final_callback:
        # Reboot-Steps: kein finaler Callback am Ende — der kommt erst
        # nach dem Reboot von der Scheduled Task. Aber bei FEHLER muss
        # trotzdem ein Error-Callback gesendet werden damit der Workflow
        # nicht ewig auf running bleibt.
        footer = (
            "\n"
            "}\n"
            "} catch {\n"
            "    $_sfOutput.Add(\"FEHLER: $($_.Exception.Message)\")\n"
            "    $_sfBody = @{\n"
            "        exit_code = 1\n"
            "        output    = ($_sfOutput -join \"`n\")\n"
            "        success   = $false\n"
            "        final     = $true\n"
            "    } | ConvertTo-Json -Compress\n"
            "    _sfPostReliable $_sfCallbackUrl $_sfBody\n"
            "}\n"
        )
    script_content = header + inner_script + footer
    # Mit BOM: powershell.exe 5.1 liest -File ohne BOM als ANSI (cp1252).
    # Dann wuerden aus UTF-8-Bytes von Umlauten/Akzenten typografische
    # Anfuehrungszeichen (0x91/0x92/0x82), die PowerShell als ' wertet und
    # die einen Single-Quoted-String vorzeitig beenden.
    script_bytes = script_content.encode("utf-8-sig")
    script_sha = _hashlib.sha256(script_bytes).hexdigest().upper()
    script_path = _os.path.join(_SCRIPTS_DIR, f"{job_id}.ps1")
    with open(script_path, "wb") as f:
        f.write(script_bytes)

    # Bootstrap-Command (~500 Bytes) — wird inline via Tactical gesendet.
    # Pruefsumme: das Skript kommt per HTTP(S) vom Proxy, der Bootstrap ueber
    # den RMM-Kanal. Ohne den Vergleich koennte ein Angreifer auf dem Weg
    # (z. B. bei http://) ein eigenes Skript unterschieben, das als SYSTEM laeuft.
    script_url_safe = _ps_quote(script_url)
    bootstrap = (
        f"Set-ExecutionPolicy Bypass -Scope Process -Force\n"
        f"$f = Join-Path $env:TEMP '{client_script_tag(job_id)}'\n"
        f"try {{\n"
        f"    $wc = New-Object Net.WebClient\n"
        f"    $wc.Proxy = [Net.GlobalProxySelection]::GetEmptyWebProxy()\n"
        f"    $wc.DownloadFile('{script_url_safe}', $f)\n"
        f"}} catch {{\n"
        f"    Start-BitsTransfer -Source '{script_url_safe}' -Destination $f -Priority Foreground\n"
        f"}}\n"
        f"if ((Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash -ne '{script_sha}') {{\n"
        f"    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue\n"
        f"    Write-Output '{_BOOTSTRAP_HASH_FAIL}'\n"
        f"    exit 1\n"
        f"}}\n"
        f"Start-Process (Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe') "
        f"-ArgumentList ('-ExecutionPolicy Bypass -File \"' + $f + '\"') -WindowStyle Hidden\n"
        f"Write-Output 'Script gestartet'\n"
    )
    return bootstrap
