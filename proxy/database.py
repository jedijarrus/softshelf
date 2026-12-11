"""
SQLite-Datenbank für den Kiosk-Proxy.

Tabellen:
  packages     – vom Admin freigeschaltete Self-Service Pakete
  chocos_cache – Chocolatey-Paketliste aus Tactical (persistent gecacht)
  agents       – registrierte Kiosk-Clients (inkl. token_version für Revocation)
  install_log  – Aktionsprotokoll (install/uninstall pro Agent)
  audit_log    – HTTP-Request-Log

Wichtig: Alle Connection-Aufrufe gehen über `_db()` — der Helper aktiviert
PRAGMA foreign_keys = ON pro Connection (SQLite enforced FKs nicht
automatisch). Damit greifen die ON DELETE CASCADE Klauseln im Schema.
"""
import json
import os
from contextlib import asynccontextmanager
import aiosqlite

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "softshelf.db")
_JSON_LEGACY = os.path.join(os.path.dirname(__file__), "packages.json")

# ── Installations-Warteschlange ──────────────────────────────────────────────
# Ein Agent darf pro Lane hoechstens EINE Operation in Arbeit haben. Parallele
# MSI-/winget-/choco-Laeufe warten sonst am globalen Windows-Installer-Mutex
# (_MSIExecute) aufeinander, haengen ewig und schicken nie einen Callback.
# Erzwungen wird das ueber den partiellen UNIQUE-Index uq_action_log_lane plus
# den NOT-EXISTS-Guard in claim_next — nicht ueber einen vorgelagerten Check.
SLOT_STATES = ("pending", "running")
INSTALLER_ACTIONS = ("install", "upgrade", "uninstall", "downgrade", "reinstall")
QUEUE_LANES = ("installer", "light", "client")

# Prioritaeten: kleiner = frueher. Gleichstand → FIFO ueber id.
PRIO_CONTINUATION = 0   # Auto-Retry, Workflow-Folgestep
PRIO_INTERACTIVE = 10   # Kiosk-Klick, Admin-Einzelaktion
PRIO_BULK = 50          # install-bulk, Profile, Rollout manuell
PRIO_BACKGROUND = 80    # Scheduled Jobs, Rollout-Ticks, Nightly


def lane_for(pkg_type: str | None, action: str | None) -> str:
    """Ordnet eine Operation ihrer Lane zu.
    - extension: eigene light-Lane, beruehrt kein MSI, laeuft parallel zu Installs
    - client_update: eigene client-Lane, Setup.exe nutzt kein MSI
    - reboot: none — haelt keinen Installer-Slot
    - Workflow-Script (pkg_type script): installer — ein Script kann selbst
      msiexec/winget aufrufen
    - alles andere (inkl. plugin, Entscheidung E1): installer
    """
    if action == "client_update" or pkg_type == "client_update":
        return "client"
    if pkg_type == "extension":
        return "light"
    if action == "reboot" or (action == "run" and pkg_type != "script"):
        return "none"
    return "installer"


def priority_for(triggered_by: str | None) -> int:
    """Prioritaet aus triggered_by ableiten (fuer Altpfade ohne explizite Prio)."""
    t = (triggered_by or "").lower()
    if t.startswith(("kiosk:", "admin:", "workflow:")):
        return PRIO_INTERACTIVE
    if t.startswith(("bulk:", "profile:", "rollout:", "compliance:")):
        return PRIO_BULK
    return PRIO_BACKGROUND


@asynccontextmanager
async def _db():
    """aiosqlite-Connection mit aktivierten Foreign Keys.

    synchronous=NORMAL: WAL-Mode ist persistent gesetzt (init_db), aber
    synchronous ist ein Per-Connection-Pragma. Default FULL fsynct jeden
    Commit — bei Health-Poll-Writes alle paar Sekunden unnoetig teuer.
    NORMAL ist die fuer WAL empfohlene Stufe (kein Datenverlust bei
    App-Crash, nur bei OS/Power-Crash maximal die letzte Transaktion).
    """
    async with aiosqlite.connect(DB_PATH) as conn:
        await conn.execute("PRAGMA foreign_keys = ON")
        await conn.execute("PRAGMA busy_timeout = 15000")
        await conn.execute("PRAGMA synchronous = NORMAL")
        yield conn


async def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    async with _db() as db:
        await db.execute("PRAGMA journal_mode = WAL")
        await db.executescript("""
            CREATE TABLE IF NOT EXISTS packages (
                name         TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                category     TEXT NOT NULL DEFAULT 'Allgemein',
                created_at   TEXT DEFAULT (datetime('now')),
                updated_at   TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS chocos_cache (
                name       TEXT PRIMARY KEY,
                cached_at  TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS agents (
                agent_id      TEXT PRIMARY KEY,
                hostname      TEXT NOT NULL,
                registered_at TEXT DEFAULT (datetime('now')),
                last_seen     TEXT DEFAULT (datetime('now')),
                token_version INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS install_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                ts           TEXT DEFAULT (datetime('now')),
                agent_id     TEXT NOT NULL,
                hostname     TEXT NOT NULL,
                package_name TEXT NOT NULL,
                display_name TEXT NOT NULL,
                action       TEXT NOT NULL CHECK(action IN ('install','uninstall'))
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          TEXT DEFAULT (datetime('now')),
                method      TEXT,
                path        TEXT,
                client_ip   TEXT,
                status      INTEGER,
                duration_ms INTEGER
            );

            CREATE TABLE IF NOT EXISTS event_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         TEXT DEFAULT (datetime('now')),
                event_type TEXT NOT NULL,
                actor      TEXT,
                details    TEXT
            );

            CREATE TABLE IF NOT EXISTS settings (
                key        TEXT PRIMARY KEY,
                value      TEXT NOT NULL DEFAULT '',
                updated_at TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS build_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at  TEXT DEFAULT (datetime('now')),
                finished_at TEXT,
                status      TEXT NOT NULL,
                log         TEXT NOT NULL DEFAULT '',
                proxy_url   TEXT,
                version     TEXT
            );

            CREATE TABLE IF NOT EXISTS admin_users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
                display_name  TEXT,
                email         TEXT,
                password_hash TEXT,
                sso_provider  TEXT,
                sso_subject   TEXT,
                is_active     INTEGER NOT NULL DEFAULT 1,
                created_at    TEXT DEFAULT (datetime('now')),
                last_login    TEXT
            );

            CREATE TABLE IF NOT EXISTS admin_sessions (
                token       TEXT PRIMARY KEY,
                user_id     INTEGER NOT NULL,
                created_at  TEXT DEFAULT (datetime('now')),
                expires_at  TEXT NOT NULL,
                last_active TEXT DEFAULT (datetime('now')),
                user_agent  TEXT,
                ip          TEXT,
                FOREIGN KEY (user_id) REFERENCES admin_users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS package_versions (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name    TEXT NOT NULL,
                version_label   TEXT NOT NULL,
                filename        TEXT,
                sha256          TEXT,
                size_bytes      INTEGER,
                install_args    TEXT,
                uninstall_cmd   TEXT,
                notes           TEXT,
                archive_type    TEXT NOT NULL DEFAULT 'single',
                entry_point     TEXT,
                archive_entries TEXT,
                uploaded_at     TEXT DEFAULT (datetime('now')),
                UNIQUE(package_name, version_label),
                FOREIGN KEY (package_name) REFERENCES packages(name) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS agent_installations (
                agent_id      TEXT NOT NULL,
                package_name  TEXT NOT NULL,
                version_id    INTEGER,
                installed_at  TEXT DEFAULT (datetime('now')),
                PRIMARY KEY (agent_id, package_name)
            );

            CREATE TABLE IF NOT EXISTS agent_blocklist (
                agent_id   TEXT PRIMARY KEY,
                hostname   TEXT,
                banned_at  TEXT DEFAULT (datetime('now')),
                banned_by  TEXT,
                reason     TEXT
            );

            CREATE TABLE IF NOT EXISTS agent_winget_state (
                agent_id          TEXT NOT NULL,
                winget_id         TEXT NOT NULL,
                installed_version TEXT,
                available_version TEXT,
                source            TEXT,
                scanned_at        TEXT DEFAULT (datetime('now')),
                PRIMARY KEY (agent_id, winget_id)
            );

            -- Ein Update, das winget auf einem Rechner auch nach den Retries
            -- (ohne --scope machine, mit --locale en-US) als „passt nicht zu
            -- diesem System" ablehnt: diese Version bekommt der Rechner nicht
            -- mehr angeboten (replace_agent_winget_state), bis eine neuere
            -- erscheint.
            CREATE TABLE IF NOT EXISTS winget_not_applicable (
                agent_id   TEXT NOT NULL,
                winget_id  TEXT NOT NULL COLLATE NOCASE,
                version    TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now')),
                PRIMARY KEY (agent_id, winget_id)
            );

            CREATE TABLE IF NOT EXISTS agent_choco_state (
                agent_id          TEXT NOT NULL,
                choco_name        TEXT NOT NULL,
                installed_version TEXT,
                available_version TEXT,
                scanned_at        TEXT DEFAULT (datetime('now')),
                PRIMARY KEY (agent_id, choco_name)
            );

            CREATE TABLE IF NOT EXISTS agent_scan_meta (
                agent_id             TEXT PRIMARY KEY,
                last_scan_at         TEXT,
                last_status          TEXT,
                last_error           TEXT,
                consecutive_failures INTEGER NOT NULL DEFAULT 0
            );

            -- Windows-Updates aus dem RMM, pro Agent (winupdate_sync.py).
            -- update_id = ID des Updates im RMM.
            CREATE TABLE IF NOT EXISTS agent_winupdates (
                agent_id       TEXT NOT NULL,
                update_id      INTEGER NOT NULL,
                kb             TEXT,
                title          TEXT,
                severity       TEXT,
                categories     TEXT,
                installed      INTEGER NOT NULL DEFAULT 0,
                downloaded     INTEGER NOT NULL DEFAULT 0,
                action         TEXT,
                result         TEXT,
                date_installed TEXT,
                info_url       TEXT,
                approved_at    TEXT,
                PRIMARY KEY (agent_id, update_id)
            );

            -- Stand des Abgleichs + letzte ausgeloeste Aktion pro Agent.
            -- status: ok | forbidden | not_found | error
            -- patch_policy: gueltige Patch-Einstellung im RMM als JSON
            -- (winupdate_sync.py), rmm_installed_at: letzter
            -- Installationsauftrag des RMM (UTC), rmm_timezone: Zeitzone des
            -- Agents im RMM.
            CREATE TABLE IF NOT EXISTS agent_winupdate_meta (
                agent_id         TEXT PRIMARY KEY,
                synced_at        TEXT,
                status           TEXT,
                error            TEXT,
                action           TEXT,
                action_at        TEXT,
                action_by        TEXT,
                patch_policy     TEXT,
                rmm_installed_at TEXT,
                rmm_timezone     TEXT
            );

            CREATE TABLE IF NOT EXISTS discovery_enrichment (
                display_name  TEXT PRIMARY KEY,
                winget_id     TEXT,
                confidence    TEXT,
                install_count INTEGER NOT NULL DEFAULT 0,
                checked_at    TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS profiles (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                name            TEXT NOT NULL UNIQUE COLLATE NOCASE,
                description     TEXT NOT NULL DEFAULT '',
                color           TEXT,
                auto_update     INTEGER NOT NULL DEFAULT 0,
                auto_update_at  TEXT,
                created_at      TEXT DEFAULT (datetime('now')),
                updated_at      TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS profile_packages (
                profile_id    INTEGER NOT NULL,
                package_name  TEXT NOT NULL,
                version_pin   TEXT,
                sort_order    INTEGER NOT NULL DEFAULT 0,
                added_at      TEXT DEFAULT (datetime('now')),
                PRIMARY KEY (profile_id, package_name),
                FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
                FOREIGN KEY (package_name) REFERENCES packages(name) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS agent_profiles (
                agent_id     TEXT NOT NULL,
                profile_id   INTEGER NOT NULL,
                assigned_at  TEXT DEFAULT (datetime('now')),
                assigned_by  TEXT,
                PRIMARY KEY (agent_id, profile_id),
                FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE,
                FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_install_log_agent  ON install_log(agent_id, id DESC);
            CREATE INDEX IF NOT EXISTS idx_profile_packages_pkg ON profile_packages(package_name);
            CREATE INDEX IF NOT EXISTS idx_agent_profiles_profile ON agent_profiles(profile_id);
            CREATE INDEX IF NOT EXISTS idx_event_log_ts ON event_log(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_event_log_type ON event_log(event_type, ts DESC);
            CREATE INDEX IF NOT EXISTS idx_agent_winget_id    ON agent_winget_state(winget_id);
            CREATE INDEX IF NOT EXISTS idx_agent_winget_avail ON agent_winget_state(available_version) WHERE available_version IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_agent_choco_name   ON agent_choco_state(choco_name);
            CREATE INDEX IF NOT EXISTS idx_agent_choco_avail  ON agent_choco_state(available_version) WHERE available_version IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_agent_winupdates_kb ON agent_winupdates(kb);
            -- NOCASE-Varianten: die Lookup-Queries vergleichen mit
            -- "= ? COLLATE NOCASE" (case-insensitive choco/winget-Namen,
            -- v2.6.x) — die BINARY-Indizes oben greifen dafuer NICHT,
            -- jede Query war ein Full-Scan ueber die State-Tabelle.
            CREATE INDEX IF NOT EXISTS idx_agent_winget_id_nc  ON agent_winget_state(winget_id COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_agent_choco_name_nc ON agent_choco_state(choco_name COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_audit_log_ts       ON audit_log(ts);
            CREATE INDEX IF NOT EXISTS idx_build_log_ts      ON build_log(started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_admin_sessions_exp  ON admin_sessions(expires_at);
            CREATE INDEX IF NOT EXISTS idx_package_versions_pkg ON package_versions(package_name);
            CREATE INDEX IF NOT EXISTS idx_package_versions_sha ON package_versions(sha256);
            CREATE INDEX IF NOT EXISTS idx_agent_installations_pkg ON agent_installations(package_name);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_sso ON admin_users(sso_provider, sso_subject)
                WHERE sso_subject IS NOT NULL;

            CREATE TABLE IF NOT EXISTS admin_api_tokens (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id      INTEGER NOT NULL,
                label        TEXT,
                token_hash   TEXT NOT NULL UNIQUE,
                scope        TEXT NOT NULL DEFAULT 'read',
                created_at   TEXT DEFAULT (datetime('now')),
                expires_at   TEXT,
                last_used_at TEXT,
                revoked_at   TEXT,
                FOREIGN KEY (user_id) REFERENCES admin_users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_admin_api_tokens_user ON admin_api_tokens(user_id);
            CREATE INDEX IF NOT EXISTS idx_admin_api_tokens_hash ON admin_api_tokens(token_hash);
        """)
        # Geplante Jobs (Maintenance-Window-Dispatches)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS scheduled_jobs (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                run_at         TEXT NOT NULL,
                action_type    TEXT NOT NULL,
                action_params  TEXT NOT NULL,
                description    TEXT,
                status         TEXT NOT NULL DEFAULT 'pending',
                created_at     TEXT DEFAULT (datetime('now')),
                created_by     INTEGER,
                executed_at    TEXT,
                result         TEXT,
                FOREIGN KEY (created_by) REFERENCES admin_users(id)
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_scheduled_status_time "
            "ON scheduled_jobs(status, run_at)"
        )

        # Rollout-Tracking (phased rollout state machine)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS rollouts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name    TEXT NOT NULL,
                display_name    TEXT,
                action          TEXT NOT NULL,
                current_phase   INTEGER NOT NULL DEFAULT 1,
                status          TEXT NOT NULL DEFAULT 'active',
                created_at      TEXT DEFAULT (datetime('now')),
                created_by      INTEGER,
                last_advanced_at TEXT,
                phase_history   TEXT,
                FOREIGN KEY (created_by) REFERENCES admin_users(id)
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_rollouts_status ON rollouts(status)"
        )
        # Race-Schutz: nur ein active Rollout pro Paket gleichzeitig.
        await db.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_rollouts_one_active "
            "ON rollouts(package_name) WHERE status = 'active'"
        )
        # Migration: target_version (Version die beim Start eingefroren wurde,
        # damit Historie spaeter zeigt was rolled out wurde — Catalog-latest
        # kann sich aendern).
        async with db.execute("PRAGMA table_info(rollouts)") as cur:
            ro_cols = {row[1] for row in await cur.fetchall()}
        if "target_version" not in ro_cols:
            await db.execute(
                "ALTER TABLE rollouts ADD COLUMN target_version TEXT"
            )

        # Action-Log (Install-Observability: pending → running → success/error)
        # Migration: alte Tabelle mit defekter FK droppen (packages hat name PK, nicht id)
        async with db.execute("PRAGMA table_info(action_log)") as cur:
            al_cols = {row[1] for row in await cur.fetchall()}
        if "package_id" in al_cols:
            await db.execute("DROP TABLE IF EXISTS action_log")
        await db.execute("""
            CREATE TABLE IF NOT EXISTS action_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id     TEXT NOT NULL,
                hostname     TEXT NOT NULL,
                package_name TEXT NOT NULL,
                display_name TEXT NOT NULL,
                pkg_type     TEXT NOT NULL,
                action       TEXT NOT NULL,
                status       TEXT NOT NULL DEFAULT 'pending',
                exit_code    INTEGER,
                error_summary TEXT,
                stdout       TEXT,
                created_at   TEXT NOT NULL DEFAULT (datetime('now')),
                completed_at TEXT,
                job_id       TEXT,
                metadata     TEXT
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_action_log_agent "
            "ON action_log(agent_id, created_at DESC)"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_action_log_status "
            "ON action_log(status)"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_action_log_pkg "
            "ON action_log(package_name, agent_id, id)"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_action_log_created "
            "ON action_log(created_at)"
        )

        # Workflow-Tabellen (Schritt-basierte Agent-Automatisierung)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS workflows (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                name              TEXT NOT NULL UNIQUE COLLATE NOCASE,
                description       TEXT NOT NULL DEFAULT '',
                steps             TEXT NOT NULL DEFAULT '[]',
                kiosk_enabled     INTEGER NOT NULL DEFAULT 0,
                kiosk_description TEXT NOT NULL DEFAULT '',
                created_at        TEXT DEFAULT (datetime('now')),
                updated_at        TEXT DEFAULT (datetime('now'))
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS workflow_runs (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                workflow_id      INTEGER NOT NULL REFERENCES workflows(id),
                agent_id         TEXT NOT NULL,
                hostname         TEXT NOT NULL DEFAULT '',
                step_snapshot    TEXT NOT NULL,
                current_step     INTEGER NOT NULL DEFAULT 0,
                status           TEXT NOT NULL DEFAULT 'pending'
                                 CHECK(status IN ('pending','running','paused','completed','failed','timed_out','cancelled')),
                step_state       TEXT DEFAULT '{}',
                step_deadline_at TEXT,
                started_at       TEXT,
                created_by       TEXT,
                updated_at       TEXT DEFAULT (datetime('now'))
            )
        """)
        await db.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_workflow_active_run "
            "ON workflow_runs(agent_id) WHERE status IN ('pending', 'running', 'paused')"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_workflow_runs_status "
            "ON workflow_runs(status)"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_workflow_runs_agent "
            "ON workflow_runs(agent_id, id DESC)"
        )
        await db.execute("""
            CREATE TABLE IF NOT EXISTS agent_workflows (
                agent_id    TEXT NOT NULL,
                workflow_id INTEGER NOT NULL,
                assigned_at TEXT DEFAULT (datetime('now')),
                assigned_by TEXT,
                PRIMARY KEY (agent_id, workflow_id),
                FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE,
                FOREIGN KEY (workflow_id) REFERENCES workflows(id) ON DELETE CASCADE
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_agent_workflows_wf "
            "ON agent_workflows(workflow_id)"
        )

        # Migration: Kiosk-Workflows (v2.6) — User-Initiierte Workflows aus dem Tray
        async with db.execute("PRAGMA table_info(workflows)") as cur:
            wf_cols = {row[1] for row in await cur.fetchall()}
        if "kiosk_enabled" not in wf_cols:
            await db.execute(
                "ALTER TABLE workflows ADD COLUMN kiosk_enabled INTEGER NOT NULL DEFAULT 0"
            )
        if "kiosk_description" not in wf_cols:
            await db.execute(
                "ALTER TABLE workflows ADD COLUMN kiosk_description TEXT NOT NULL DEFAULT ''"
            )
        async with db.execute("PRAGMA table_info(workflow_runs)") as cur:
            wfr_cols = {row[1] for row in await cur.fetchall()}
        if "created_by" not in wfr_cols:
            await db.execute(
                "ALTER TABLE workflow_runs ADD COLUMN created_by TEXT"
            )

        # Migration: job_id Spalte fuer Callback-Pattern
        async with db.execute("PRAGMA table_info(action_log)") as cur:
            al_cols_now = {row[1] for row in await cur.fetchall()}
        if "job_id" not in al_cols_now:
            await db.execute(
                "ALTER TABLE action_log ADD COLUMN job_id TEXT"
            )
        await db.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_action_log_job "
            "ON action_log(job_id) WHERE job_id IS NOT NULL"
        )
        if "metadata" not in al_cols_now:
            await db.execute(
                "ALTER TABLE action_log ADD COLUMN metadata TEXT"
            )
        if "workflow_run_id" not in al_cols_now:
            await db.execute(
                "ALTER TABLE action_log ADD COLUMN workflow_run_id INTEGER "
                "REFERENCES workflow_runs(id)"
            )
        if "error_acked_at" not in al_cols_now:
            await db.execute(
                "ALTER TABLE action_log ADD COLUMN error_acked_at TEXT"
            )
        if "triggered_by" not in al_cols_now:
            # v2.6.x: wer/was hat die Action ausgeloest. Format:
            # 'admin:<user>', 'kiosk:<user>', 'workflow:<run_id>',
            # 'bulk:<user>', 'profile:<id>', 'rollout:<id>',
            # 'system:autoupdate', 'queue'. NULL = legacy.
            await db.execute(
                "ALTER TABLE action_log ADD COLUMN triggered_by TEXT"
            )

        # Migration: Installations-Warteschlange (Lanes, Prioritaet, Claim).
        # lane NULL = Altzeile ohne Queue-Verwaltung; zaehlt im Claim-Guard
        # trotzdem als belegter installer-Slot, wenn sie offen ist.
        for col, ddl in (
            ("lane", "TEXT"),
            ("priority", f"INTEGER NOT NULL DEFAULT {PRIO_BACKGROUND}"),
            ("queued_at", "TEXT"),
            ("claimed_at", "TEXT"),
            ("request", "TEXT"),
            ("queue_reason", "TEXT"),
            ("attempts", "INTEGER NOT NULL DEFAULT 0"),
            # 1 = von Hand beendet, Rechner war offline: Prozesse vor dem
            # naechsten Auftrag an diesen Rechner noch stoppen
            ("kill_pending", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in al_cols_now:
                await db.execute(f"ALTER TABLE action_log ADD COLUMN {col} {ddl}")
        # Wartende Altzeilen in die Queue uebernehmen. Offene pending/running-
        # Zeilen bleiben bei lane NULL, damit der UNIQUE-Index an Altdaten
        # nicht scheitern kann.
        await db.execute(
            "UPDATE action_log SET "
            "  lane = CASE WHEN pkg_type = 'client_update' THEN 'client' "
            "              WHEN pkg_type = 'extension' THEN 'light' "
            "              ELSE 'installer' END, "
            "  queued_at = COALESCE(queued_at, created_at) "
            "WHERE status = 'queued' AND lane IS NULL"
        )
        try:
            await db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_action_log_lane "
                "ON action_log(agent_id, lane) "
                "WHERE lane IN ('installer','light','client') "
                "AND status IN ('pending','running')"
            )
        except Exception:
            # Darf den Boot nicht verhindern — claim_next schuetzt dann
            # weiterhin ueber den NOT-EXISTS-Guard.
            import logging
            logging.getLogger("softshelf.db").exception(
                "uq_action_log_lane konnte nicht angelegt werden"
            )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_action_log_queue "
            "ON action_log(agent_id, lane, priority, id) WHERE status = 'queued'"
        )

        # Migration: role-Spalte auf admin_users fuer RBAC
        async with db.execute("PRAGMA table_info(admin_users)") as cur:
            au_cols = {row[1] for row in await cur.fetchall()}
        if "role" not in au_cols:
            await db.execute(
                "ALTER TABLE admin_users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'"
            )

        # Migration: ring-Spalte fuer phased rollout
        # Semantik v1.7.2: Ring 1 = Canary, Ring 2 = Pilot, Ring 3 = Produktion
        # (Default). Frueher (experimentell) war ring=0 Default — wir
        # migrieren alte Werte einmal auf 3.
        async with db.execute("PRAGMA table_info(agents)") as cur:
            agent_cols = {row[1] for row in await cur.fetchall()}
        if "ring" not in agent_cols:
            await db.execute("ALTER TABLE agents ADD COLUMN ring INTEGER NOT NULL DEFAULT 3")
        # Einmaliger Legacy-Migrate: ring=0 → 3 (Produktion).
        await db.execute("UPDATE agents SET ring = 3 WHERE ring = 0")

        # Migration: token_version-Spalte für ältere Installationen nachziehen
        async with db.execute("PRAGMA table_info(agents)") as cur:
            cols = {row[1] for row in await cur.fetchall()}
        if "token_version" not in cols:
            await db.execute("ALTER TABLE agents ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1")
        if "logged_in_user" not in cols:
            await db.execute("ALTER TABLE agents ADD COLUMN logged_in_user TEXT")

        # Migration: Client-Telemetrie (v2.4 / Agent-Management-Modul)
        if "client_version" not in cols:
            await db.execute("ALTER TABLE agents ADD COLUMN client_version TEXT")
        if "client_version_at" not in cols:
            await db.execute("ALTER TABLE agents ADD COLUMN client_version_at TEXT")
        if "os_version" not in cols:
            await db.execute("ALTER TABLE agents ADD COLUMN os_version TEXT")
        if "tray_uptime_s" not in cols:
            await db.execute("ALTER TABLE agents ADD COLUMN tray_uptime_s INTEGER")
        if "last_telemetry_at" not in cols:
            await db.execute("ALTER TABLE agents ADD COLUMN last_telemetry_at TEXT")

        # Migration: audit_log.actor (Admin-Benutzer bzw. API-Token)
        async with db.execute("PRAGMA table_info(audit_log)") as cur:
            al_cols = {row[1] for row in await cur.fetchall()}
        if "actor" not in al_cols:
            await db.execute("ALTER TABLE audit_log ADD COLUMN actor TEXT")

        # Migration: build_log.is_current + setup_sha (v2.4)
        async with db.execute("PRAGMA table_info(build_log)") as cur:
            bl_cols = {row[1] for row in await cur.fetchall()}
        if "is_current" not in bl_cols:
            await db.execute(
                "ALTER TABLE build_log ADD COLUMN is_current INTEGER NOT NULL DEFAULT 0"
            )
        if "setup_sha" not in bl_cols:
            await db.execute("ALTER TABLE build_log ADD COLUMN setup_sha TEXT")
        if "tray_sha" not in bl_cols:
            await db.execute("ALTER TABLE build_log ADD COLUMN tray_sha TEXT")

        # Migration: agent_installations.installed_sha (fuer Plugin-Updates)
        async with db.execute("PRAGMA table_info(agent_installations)") as cur:
            ai_cols = {row[1] for row in await cur.fetchall()}
        if "installed_sha" not in ai_cols:
            await db.execute(
                "ALTER TABLE agent_installations ADD COLUMN installed_sha TEXT"
            )

        # Admin-Einladungen (v2.5)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS admin_invitations (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                token             TEXT NOT NULL UNIQUE,
                role              TEXT NOT NULL,
                email_hint        TEXT,
                created_by        INTEGER NOT NULL,
                created_at        TEXT NOT NULL DEFAULT (datetime('now')),
                expires_at        TEXT NOT NULL,
                accepted_at       TEXT,
                accepted_user_id  INTEGER,
                revoked_at        TEXT,
                FOREIGN KEY (created_by)       REFERENCES admin_users(id),
                FOREIGN KEY (accepted_user_id) REFERENCES admin_users(id) ON DELETE SET NULL
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_admin_invitations_token "
            "ON admin_invitations(token)"
        )

        # Mitteilungen an Benutzer (v2.10): Zielgruppen, Mitteilungen,
        # Ausgaben (je Termin einer Serie) und Quittungen je Geraet+User.
        await db.execute("""
            CREATE TABLE IF NOT EXISTS target_groups (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
                kind        TEXT NOT NULL CHECK(kind IN ('static','dynamic')),
                agent_ids   TEXT NOT NULL DEFAULT '[]',
                rules       TEXT NOT NULL DEFAULT '[]',
                created_by  TEXT,
                created_at  TEXT DEFAULT (datetime('now')),
                updated_at  TEXT DEFAULT (datetime('now'))
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                header           TEXT NOT NULL DEFAULT 'IT informiert',
                title            TEXT NOT NULL,
                body             TEXT NOT NULL DEFAULT '',
                severity         TEXT NOT NULL DEFAULT 'info'
                                 CHECK(severity IN ('info','wichtig','kritisch')),
                link_url         TEXT,
                link_label       TEXT,
                target_group_id  INTEGER REFERENCES target_groups(id),
                schedule         TEXT NOT NULL DEFAULT '{"mode":"once"}',
                show_hours       INTEGER NOT NULL DEFAULT 24,
                valid_from       TEXT NOT NULL,
                valid_until      TEXT,
                status           TEXT NOT NULL DEFAULT 'active'
                                 CHECK(status IN ('active','paused','cancelled')),
                created_by       TEXT,
                created_at       TEXT DEFAULT (datetime('now')),
                updated_at       TEXT DEFAULT (datetime('now'))
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS message_occurrences (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id  INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                fire_at     TEXT NOT NULL,
                expires_at  TEXT NOT NULL,
                UNIQUE(message_id, fire_at)
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_msg_occ_window "
            "ON message_occurrences(fire_at, expires_at)"
        )
        await db.execute("""
            CREATE TABLE IF NOT EXISTS message_receipts (
                occurrence_id  INTEGER NOT NULL REFERENCES message_occurrences(id) ON DELETE CASCADE,
                agent_id       TEXT NOT NULL,
                win_user       TEXT NOT NULL DEFAULT '',
                delivered_at   TEXT,
                shown_at       TEXT,
                acked_at       TEXT,
                PRIMARY KEY (occurrence_id, agent_id, win_user)
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_msg_receipts_agent "
            "ON message_receipts(agent_id, win_user)"
        )
        # v2.11: Zielgeraete-Snapshot je Ausgabe (JSON-Liste der agent_ids)
        async with db.execute("PRAGMA table_info(message_occurrences)") as cur:
            occ_cols = {row[1] for row in await cur.fetchall()}
        if "target_ids" not in occ_cols:
            await db.execute("ALTER TABLE message_occurrences ADD COLUMN target_ids TEXT")
        await db.commit()

        # Migration: custom-package-Felder + winget-Felder
        async with db.execute("PRAGMA table_info(packages)") as cur:
            pkg_cols = {row[1] for row in await cur.fetchall()}
        for col, ddl in [
            ("type",               "TEXT NOT NULL DEFAULT 'choco'"),
            ("filename",           "TEXT"),
            ("sha256",             "TEXT"),
            ("size_bytes",         "INTEGER"),
            ("install_args",       "TEXT"),
            ("uninstall_cmd",      "TEXT"),
            ("detection_name",     "TEXT"),
            ("current_version_id", "INTEGER"),
            ("archive_type",       "TEXT NOT NULL DEFAULT 'single'"),
            ("entry_point",        "TEXT"),
            ("winget_version",     "TEXT"),
            ("version_pin",        "TEXT"),
            ("winget_publisher",   "TEXT"),
            ("winget_scope",       "TEXT NOT NULL DEFAULT 'auto'"),
            ("required",           "INTEGER NOT NULL DEFAULT 0"),
            ("notes",              "TEXT"),
            ("staged_rollout",     "INTEGER NOT NULL DEFAULT 0"),
            ("hidden_in_kiosk",    "INTEGER NOT NULL DEFAULT 0"),
            ("auto_advance",       "INTEGER NOT NULL DEFAULT 0"),
            ("install_timeout",    "INTEGER NOT NULL DEFAULT 120"),
            ("uninstall_timeout",  "INTEGER"),
            ("run_as_user",        "INTEGER NOT NULL DEFAULT 0"),
            ("check_reboot",       "INTEGER NOT NULL DEFAULT 0"),
            ("hide_uninstall",     "INTEGER NOT NULL DEFAULT 0"),
            ("process_check",      "TEXT NOT NULL DEFAULT ''"),
            ("plugin_host",        "TEXT"),
            ("plugin_folder",      "TEXT"),
            ("ext_private_key",    "TEXT"),
            ("ext_id",             "TEXT"),
            ("ext_version",        "TEXT"),
            ("ext_managed_cfg",    "TEXT"),
        ]:
            if col not in pkg_cols:
                await db.execute(f"ALTER TABLE packages ADD COLUMN {col} {ddl}")

        # Migration: winget_version → version_pin (idempotent)
        await db.execute(
            "UPDATE packages SET version_pin = winget_version "
            "WHERE winget_version IS NOT NULL AND version_pin IS NULL"
        )
        await db.commit()

        # Migration: archive-Felder in package_versions
        async with db.execute("PRAGMA table_info(package_versions)") as cur:
            pv_cols = {row[1] for row in await cur.fetchall()}
        for col, ddl in [
            ("archive_type",    "TEXT NOT NULL DEFAULT 'single'"),
            ("entry_point",     "TEXT"),
            ("archive_entries", "TEXT"),
        ]:
            if col not in pv_cols:
                await db.execute(f"ALTER TABLE package_versions ADD COLUMN {col} {ddl}")

        # Migration: install_count in discovery_enrichment für ältere Installationen
        async with db.execute("PRAGMA table_info(discovery_enrichment)") as cur:
            de_cols = {row[1] for row in await cur.fetchall()}
        if "install_count" not in de_cols:
            await db.execute(
                "ALTER TABLE discovery_enrichment ADD COLUMN install_count INTEGER NOT NULL DEFAULT 0"
            )

        # Migration: last_action_error/at in agent_scan_meta für post-action
        # Fehler-Reporting (z.B. winget Installer-Technology-Mismatch)
        async with db.execute("PRAGMA table_info(agent_scan_meta)") as cur:
            sm_cols = {row[1] for row in await cur.fetchall()}
        if "last_action_error" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN last_action_error TEXT"
            )
        if "last_action_at" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN last_action_at TEXT"
            )
        if "last_action_package" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN last_action_package TEXT"
            )
        if "last_action_full_output" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN last_action_full_output TEXT"
            )
        if "last_action_action" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN last_action_action TEXT"
            )
        if "last_action_error_acked_at" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN last_action_error_acked_at TEXT"
            )
        # Laufende Inventur (inventory_scan.py): eigener Zeitstempel + Fehler-
        # zaehler, unabhaengig von last_scan_at (das auch gezielte Re-Scans
        # und choco-only-Scans setzen).
        if "auto_scan_at" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN auto_scan_at TEXT"
            )
        if "auto_scan_failures" not in sm_cols:
            await db.execute(
                "ALTER TABLE agent_scan_meta ADD COLUMN auto_scan_failures "
                "INTEGER NOT NULL DEFAULT 0"
            )

        # Migration: Windows-Updates — Freigabe-Zeitpunkt pro Update,
        # Patch-Einstellung des RMM pro Agent
        async with db.execute("PRAGMA table_info(agent_winupdates)") as cur:
            awu_cols = {row[1] for row in await cur.fetchall()}
        if "approved_at" not in awu_cols:
            await db.execute("ALTER TABLE agent_winupdates ADD COLUMN approved_at TEXT")
        async with db.execute("PRAGMA table_info(agent_winupdate_meta)") as cur:
            awm_cols = {row[1] for row in await cur.fetchall()}
        for col in ("patch_policy", "rmm_installed_at", "rmm_timezone"):
            if col not in awm_cols:
                await db.execute(f"ALTER TABLE agent_winupdate_meta ADD COLUMN {col} TEXT")

        # Migration: profile.auto_update + auto_update_at
        async with db.execute("PRAGMA table_info(profiles)") as cur:
            prof_cols = {row[1] for row in await cur.fetchall()}
        if "auto_update" not in prof_cols:
            await db.execute(
                "ALTER TABLE profiles ADD COLUMN auto_update INTEGER NOT NULL DEFAULT 0"
            )
        if "auto_update_at" not in prof_cols:
            await db.execute(
                "ALTER TABLE profiles ADD COLUMN auto_update_at TEXT"
            )

        await db.commit()

    await _migrate_custom_packages_to_versions()

    await _migrate_json_if_needed()

    await _backfill_choco_agent_installations()


async def _migrate_custom_packages_to_versions():
    """
    Migration: bestehende custom-Pakete mit dem flachen filename/sha256-Schema
    bekommen automatisch einen package_versions-Eintrag (Label 'v1') und
    werden über current_version_id verlinkt. Idempotent.
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT name, filename, sha256, size_bytes, install_args, uninstall_cmd "
            "FROM packages "
            "WHERE type='custom' "
            "AND sha256 IS NOT NULL AND sha256 != '' "
            "AND (current_version_id IS NULL OR current_version_id = 0)"
        ) as cur:
            rows = [dict(r) for r in await cur.fetchall()]

        for r in rows:
            # Hat dieses Paket schon eine Version? Dann nur den Pointer setzen.
            async with db.execute(
                "SELECT id FROM package_versions "
                "WHERE package_name = ? ORDER BY id ASC LIMIT 1",
                (r["name"],),
            ) as cur:
                existing = await cur.fetchone()

            if existing:
                version_id = existing[0]
            else:
                cur = await db.execute(
                    "INSERT INTO package_versions "
                    "(package_name, version_label, filename, sha256, size_bytes, "
                    " install_args, uninstall_cmd, notes) "
                    "VALUES (?, 'v1', ?, ?, ?, ?, ?, ?)",
                    (r["name"], r["filename"], r["sha256"], r["size_bytes"],
                     r["install_args"], r["uninstall_cmd"],
                     "Auto-Migration aus flachem Schema"),
                )
                version_id = cur.lastrowid

            await db.execute(
                "UPDATE packages SET current_version_id = ? WHERE name = ?",
                (version_id, r["name"]),
            )
        if rows:
            await db.commit()


async def _backfill_choco_agent_installations():
    """
    Migration: für jeden choco-Install im install_log dessen letzte Aktion
    'install' war (nicht 'uninstall' danach) und der noch keinen
    agent_installations-Eintrag hat, einen anlegen. Idempotent — läuft beim
    Start und tut nichts wenn alle Tracking-Einträge schon vorhanden sind.

    Wird gebraucht für Agents die VOR der Einführung des choco-Trackings
    (v1.4.0) Pakete via Softshelf installiert haben — sonst würde Pass 3 in
    get_agent_software diese Pakete nicht als deterministisch verwaltet
    erkennen können.
    """
    async with _db() as db:
        async with db.execute(
            """
            SELECT DISTINCT l.agent_id, l.package_name
            FROM install_log l
            JOIN packages p ON p.name = l.package_name
            LEFT JOIN agent_installations i
              ON i.agent_id = l.agent_id AND i.package_name = l.package_name
            WHERE p.type = 'choco'
              AND i.agent_id IS NULL
              AND l.id = (
                SELECT MAX(l2.id) FROM install_log l2
                WHERE l2.agent_id = l.agent_id
                  AND l2.package_name = l.package_name
              )
              AND l.action = 'install'
            """
        ) as cur:
            rows = await cur.fetchall()
        for agent_id, package_name in rows:
            await db.execute(
                "INSERT INTO agent_installations (agent_id, package_name, version_id) "
                "VALUES (?, ?, NULL)",
                (agent_id, package_name),
            )
        if rows:
            await db.commit()


async def _migrate_json_if_needed():
    """Importiert packages.json einmalig falls vorhanden."""
    if not os.path.exists(_JSON_LEGACY):
        return
    async with _db() as db:
        async with db.execute("SELECT COUNT(*) FROM packages") as cur:
            if (await cur.fetchone())[0] > 0:
                return
    with open(_JSON_LEGACY, encoding="utf-8") as f:
        data = json.load(f)
    for name, val in data.items():
        if isinstance(val, str):
            await upsert_package(name, val, "Allgemein")
        elif isinstance(val, dict):
            await upsert_package(name, val.get("display_name", name), val.get("category", "Allgemein"))
    os.rename(_JSON_LEGACY, _JSON_LEGACY + ".migrated")


async def health_ping():
    """Wirft Exception wenn DB nicht erreichbar – für /health."""
    async with _db() as db:
        async with db.execute("SELECT 1") as cur:
            await cur.fetchone()


async def cleanup_old_logs(days: int) -> int:
    """Löscht audit_log, install_log und event_log Einträge älter als N Tage.
    Returns Gesamt-Anzahl gelöschter Zeilen."""
    if days <= 0:
        return 0
    total = 0
    async with _db() as db:
        for tbl in ("audit_log", "install_log", "event_log"):
            try:
                cur = await db.execute(
                    f"DELETE FROM {tbl} WHERE ts < datetime('now', ?)",
                    (f"-{days} days",),
                )
                total += cur.rowcount or 0
            except Exception:
                pass
        await db.commit()
    return total


# ── Packages ──────────────────────────────────────────────────────────────────

_PKG_COLS = (
    "name, display_name, category, type, filename, sha256, size_bytes, "
    "install_args, uninstall_cmd, detection_name, current_version_id, "
    "archive_type, entry_point, version_pin, winget_publisher, winget_scope, "
    "required, notes, staged_rollout, hidden_in_kiosk, auto_advance, "
    "install_timeout, uninstall_timeout, run_as_user, check_reboot, "
    "hide_uninstall, process_check, plugin_host, plugin_folder, "
    "ext_id, ext_version, ext_managed_cfg"
)


async def get_packages() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_PKG_COLS} FROM packages ORDER BY category, display_name"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_package(name: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_PKG_COLS} FROM packages WHERE name = ?", (name,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_package_by_sha(sha256: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_PKG_COLS} FROM packages WHERE sha256 = ?", (sha256,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_package_names() -> set[str]:
    async with _db() as db:
        async with db.execute("SELECT name FROM packages") as cur:
            return {r[0] for r in await cur.fetchall()}


async def get_name_map() -> dict[str, str]:
    """Gibt {choco_name: display_name} zurück – für install/uninstall Checks."""
    async with _db() as db:
        async with db.execute("SELECT name, display_name FROM packages") as cur:
            return {r[0]: r[1] for r in await cur.fetchall()}


async def upsert_package(name: str, display_name: str, category: str = "Allgemein"):
    """Choco-Paket einfügen oder aktualisieren (legacy/Standardfall)."""
    async with _db() as db:
        await db.execute("""
            INSERT INTO packages (name, display_name, category, type)
            VALUES (?, ?, ?, 'choco')
            ON CONFLICT(name) DO UPDATE SET
                display_name = excluded.display_name,
                category     = excluded.category,
                updated_at   = datetime('now')
        """, (name, display_name, category))
        await db.commit()


async def upsert_custom_package(
    name: str,
    display_name: str,
    category: str,
    filename: str,
    sha256: str,
    size_bytes: int,
    install_args: str,
    uninstall_cmd: str | None,
    detection_name: str | None,
    archive_type: str = "single",
    entry_point: str | None = None,
):
    """Custom-Paket (MSI/EXE oder Programm-Ordner) einfügen oder aktualisieren."""
    async with _db() as db:
        await db.execute("""
            INSERT INTO packages (
                name, display_name, category, type,
                filename, sha256, size_bytes,
                install_args, uninstall_cmd, detection_name,
                archive_type, entry_point
            )
            VALUES (?, ?, ?, 'custom', ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                display_name   = excluded.display_name,
                category       = excluded.category,
                type           = 'custom',
                filename       = excluded.filename,
                sha256         = excluded.sha256,
                size_bytes     = excluded.size_bytes,
                install_args   = excluded.install_args,
                uninstall_cmd  = excluded.uninstall_cmd,
                detection_name = excluded.detection_name,
                archive_type   = excluded.archive_type,
                entry_point    = excluded.entry_point,
                updated_at     = datetime('now')
        """, (
            name, display_name, category,
            filename, sha256, size_bytes,
            install_args, uninstall_cmd, detection_name,
            archive_type, entry_point,
        ))
        await db.commit()


async def upsert_plugin_package(
    name: str,
    display_name: str,
    category: str,
    plugin_host: str,
    plugin_folder: str,
    filename: str,
    sha256: str,
    size_bytes: int,
):
    """Plugin-Paket (Notepad++/KeePass/...) einfügen oder aktualisieren."""
    async with _db() as db:
        await db.execute("""
            INSERT INTO packages (
                name, display_name, category, type,
                filename, sha256, size_bytes,
                plugin_host, plugin_folder
            )
            VALUES (?, ?, ?, 'plugin', ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                display_name   = excluded.display_name,
                category       = excluded.category,
                type           = 'plugin',
                filename       = excluded.filename,
                sha256         = excluded.sha256,
                size_bytes     = excluded.size_bytes,
                plugin_host    = excluded.plugin_host,
                plugin_folder  = excluded.plugin_folder,
                updated_at     = datetime('now')
        """, (
            name, display_name, category,
            filename, sha256, size_bytes,
            plugin_host, plugin_folder,
        ))
        await db.commit()


async def upsert_extension_package(
    name: str,
    display_name: str,
    category: str,
    ext_id: str,
    ext_version: str,
    ext_private_key: str,
    ext_managed_cfg: str,
    filename: str,
    sha256: str,
    size_bytes: int,
):
    """Browser-Extension-Paket (Chrome/Edge) einfuegen/aktualisieren.
    ext_private_key wird nur beim ersten Upload gesetzt und danach NICHT
    ueberschrieben (ID-Stabilitaet) — Caller laedt den vorhandenen Key vorher."""
    async with _db() as db:
        await db.execute("""
            INSERT INTO packages (
                name, display_name, category, type,
                filename, sha256, size_bytes,
                ext_id, ext_version, ext_private_key, ext_managed_cfg
            )
            VALUES (?, ?, ?, 'extension', ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                display_name    = excluded.display_name,
                category        = excluded.category,
                type            = 'extension',
                filename        = excluded.filename,
                sha256          = excluded.sha256,
                size_bytes      = excluded.size_bytes,
                ext_id          = excluded.ext_id,
                ext_version     = excluded.ext_version,
                ext_private_key = excluded.ext_private_key,
                ext_managed_cfg = excluded.ext_managed_cfg,
                updated_at      = datetime('now')
        """, (
            name, display_name, category,
            filename, sha256, size_bytes,
            ext_id, ext_version, ext_private_key, ext_managed_cfg,
        ))
        await db.commit()


async def get_extension_private_key(name: str) -> str | None:
    """Privaten Signing-Key einer Extension lesen (nur fuer CRX-Packen).
    Bewusst getrennt von get_package, damit der Key nicht in normale
    Package-Responses leakt."""
    async with _db() as db:
        async with db.execute(
            "SELECT ext_private_key FROM packages WHERE name = ? AND type = 'extension'",
            (name,),
        ) as cur:
            row = await cur.fetchone()
            return row[0] if row and row[0] else None


async def get_extension_by_ext_id(ext_id: str) -> dict | None:
    """Extension-Paket per Chromium-ext_id (fuer CRX-/update.xml-Hosting)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_PKG_COLS} FROM packages "
            "WHERE ext_id = ? AND type = 'extension'",
            (ext_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def delete_package(name: str):
    async with _db() as db:
        await db.execute("DELETE FROM packages WHERE name = ?", (name,))
        await db.commit()


async def sha256_usage_count(sha256: str) -> int:
    """Anzahl Pakete die diesen SHA-256-Hash referenzieren (für safe-file-delete)."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM packages WHERE sha256 = ?", (sha256,)
        ) as cur:
            return (await cur.fetchone())[0]


# ── Package Versions ──────────────────────────────────────────────────────────


async def add_package_version(
    package_name: str,
    version_label: str,
    filename: str | None,
    sha256: str | None,
    size_bytes: int | None,
    install_args: str | None,
    uninstall_cmd: str | None,
    notes: str | None,
    archive_type: str = "single",
    entry_point: str | None = None,
    archive_entries: str | None = None,
) -> int:
    """Neue Version anlegen. Wirft IntegrityError bei doppeltem Label."""
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO package_versions "
            "(package_name, version_label, filename, sha256, size_bytes, "
            " install_args, uninstall_cmd, notes, "
            " archive_type, entry_point, archive_entries) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (package_name, version_label, filename, sha256, size_bytes,
             install_args, uninstall_cmd, notes,
             archive_type, entry_point, archive_entries),
        )
        await db.commit()
        return cur.lastrowid


_PV_COLS = (
    "id, package_name, version_label, filename, sha256, size_bytes, "
    "install_args, uninstall_cmd, notes, archive_type, entry_point, "
    "archive_entries, uploaded_at"
)


async def get_package_versions(package_name: str) -> list[dict]:
    """Alle Versionen eines Pakets, neueste zuerst, mit is_current Flag."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT v.id, v.package_name, v.version_label, v.filename, v.sha256, "
            f"v.size_bytes, v.install_args, v.uninstall_cmd, v.notes, "
            f"v.archive_type, v.entry_point, v.archive_entries, v.uploaded_at, "
            f"(p.current_version_id = v.id) AS is_current "
            f"FROM package_versions v "
            f"JOIN packages p ON p.name = v.package_name "
            f"WHERE v.package_name = ? "
            f"ORDER BY v.id DESC",
            (package_name,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_package_version(version_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_PV_COLS} FROM package_versions WHERE id = ?",
            (version_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_current_package_version(package_name: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT v.id, v.package_name, v.version_label, v.filename, v.sha256, "
            f"v.size_bytes, v.install_args, v.uninstall_cmd, v.notes, "
            f"v.archive_type, v.entry_point, v.archive_entries, v.uploaded_at "
            f"FROM package_versions v "
            f"JOIN packages p ON p.current_version_id = v.id "
            f"WHERE p.name = ?",
            (package_name,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def set_current_package_version(package_name: str, version_id: int):
    """Setzt die aktuelle Version eines Pakets und synchronisiert die flachen
    Felder in `packages` (filename/sha256/archive_type/entry_point/...)
    damit Code der direkt auf packages.* zugreift die richtige Version sieht."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT package_name, filename, sha256, size_bytes, install_args, "
            "uninstall_cmd, archive_type, entry_point "
            "FROM package_versions WHERE id = ?",
            (version_id,),
        ) as cur:
            v = await cur.fetchone()
        if not v:
            raise ValueError("Version nicht gefunden")
        if v["package_name"] != package_name:
            raise ValueError("Version gehört nicht zu diesem Paket")
        await db.execute(
            "UPDATE packages SET "
            "current_version_id = ?, "
            "filename       = ?, "
            "sha256         = ?, "
            "size_bytes     = ?, "
            "install_args   = ?, "
            "uninstall_cmd  = ?, "
            "archive_type   = ?, "
            "entry_point    = ?, "
            "updated_at     = datetime('now') "
            "WHERE name = ?",
            (version_id, v["filename"], v["sha256"], v["size_bytes"],
             v["install_args"], v["uninstall_cmd"],
             v["archive_type"] or "single", v["entry_point"], package_name),
        )
        await db.commit()


async def delete_package_version(
    version_id: int, expected_package_name: str | None = None
) -> dict | None:
    """Löscht eine Version. Wirft ValueError wenn es die aktuelle Version ist
    (Caller muss zuerst eine andere als current setzen) oder wenn
    expected_package_name nicht zur Version passt (Schutz gegen "delete-by-id
    mit falschem Pfad"). Gibt {filename, sha256, package_name} der gelöschten
    Version zurück damit der Caller die Datei aufräumen kann."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT v.id, v.package_name, v.filename, v.sha256, "
            "(p.current_version_id = v.id) AS is_current "
            "FROM package_versions v "
            "JOIN packages p ON p.name = v.package_name "
            "WHERE v.id = ?",
            (version_id,),
        ) as cur:
            row = await cur.fetchone()
        if not row:
            return None
        if expected_package_name is not None and row["package_name"] != expected_package_name:
            raise ValueError(
                f"Version {version_id} gehört zu '{row['package_name']}', nicht zu '{expected_package_name}'"
            )
        if row["is_current"]:
            raise ValueError(
                "Aktuelle Version kann nicht gelöscht werden — vorher andere Version aktiv setzen"
            )
        await db.execute("DELETE FROM package_versions WHERE id = ?", (version_id,))
        await db.commit()
        return {
            "filename":     row["filename"],
            "sha256":       row["sha256"],
            "package_name": row["package_name"],
        }


async def count_versions_with_sha(sha256: str) -> int:
    """Anzahl Versionen die diesen SHA-256 referenzieren (für safe-file-delete)."""
    if not sha256:
        return 0
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM package_versions WHERE sha256 = ?",
            (sha256,),
        ) as cur:
            return (await cur.fetchone())[0]


async def get_existing_version_labels(package_name: str) -> set[str]:
    async with _db() as db:
        async with db.execute(
            "SELECT version_label FROM package_versions WHERE package_name = ?",
            (package_name,),
        ) as cur:
            return {r[0] for r in await cur.fetchall()}


async def count_package_versions(package_name: str) -> int:
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM package_versions WHERE package_name = ?",
            (package_name,),
        ) as cur:
            return (await cur.fetchone())[0]


async def delete_versions_for_package(package_name: str):
    """Bulk-delete aller Versionen — ohne current-Check. Nur beim
    kompletten Löschen eines Pakets verwenden."""
    async with _db() as db:
        await db.execute(
            "DELETE FROM package_versions WHERE package_name = ?",
            (package_name,),
        )
        await db.commit()


async def update_version_entry_point(version_id: int, entry_point: str):
    async with _db() as db:
        await db.execute(
            "UPDATE package_versions SET entry_point = ? WHERE id = ?",
            (entry_point, version_id),
        )
        await db.commit()


# ── Agent Installations ───────────────────────────────────────────────────────


async def set_agent_installation(
    agent_id: str, package_name: str, version_id: int | None,
    installed_sha: str | None = None,
):
    """Trackt dass ein Agent ein bestimmtes Paket auf einer bestimmten Version
    installiert hat. Upsert-safe.

    `installed_sha` wird fuer Plugins (kein package_versions-Eintrag) benutzt
    um Update-Detection per sha-Vergleich zu ermoeglichen."""
    async with _db() as db:
        await db.execute(
            "INSERT INTO agent_installations (agent_id, package_name, version_id, installed_sha) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT(agent_id, package_name) DO UPDATE SET "
            "version_id = excluded.version_id, "
            "installed_sha = excluded.installed_sha, "
            "installed_at = datetime('now')",
            (agent_id, package_name, version_id, installed_sha),
        )
        await db.commit()


async def delete_agent_installation(agent_id: str, package_name: str):
    async with _db() as db:
        await db.execute(
            "DELETE FROM agent_installations WHERE agent_id = ? AND package_name = ?",
            (agent_id, package_name),
        )
        await db.commit()


async def delete_installations_for_package(package_name: str):
    """Wird beim Löschen eines Pakets aufgerufen."""
    async with _db() as db:
        await db.execute(
            "DELETE FROM agent_installations WHERE package_name = ?",
            (package_name,),
        )
        await db.commit()


async def get_agent_installations(agent_id: str) -> list[dict]:
    """Welche Pakete hat dieser Agent über das Self-Service-Center installiert?

    Outdated-Logik:
      - custom: i.version_id != p.current_version_id
      - plugin: p.type='plugin' und i.installed_sha != p.sha256 (re-upload mit
        neuem File-Hash markiert Agents mit altem Hash als outdated)
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT i.package_name, i.version_id, i.installed_at, i.installed_sha, "
            "p.display_name, p.type, p.current_version_id, p.sha256 AS pkg_sha256, "
            "v.version_label, "
            "(CASE "
            "   WHEN p.type = 'plugin' THEN "
            "        (p.sha256 IS NOT NULL AND i.installed_sha IS NOT NULL "
            "         AND i.installed_sha != p.sha256) "
            "   ELSE "
            "        (i.version_id IS NOT NULL "
            "         AND p.current_version_id IS NOT NULL "
            "         AND i.version_id != p.current_version_id) "
            " END) AS outdated "
            "FROM agent_installations i "
            "JOIN packages p ON p.name = i.package_name "
            "LEFT JOIN package_versions v ON v.id = i.version_id "
            "WHERE i.agent_id = ? "
            "ORDER BY p.display_name",
            (agent_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_installations_for_package(package_name: str) -> list[dict]:
    """Welche Agents haben dieses Paket installiert (mit Version-Info)?

    Outdated wird type-aware berechnet: custom via version_id, plugin via sha256."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT i.agent_id, i.version_id, i.installed_at, i.installed_sha, "
            "a.hostname, a.last_seen, a.ring, a.logged_in_user, "
            "v.version_label, "
            "p.current_version_id, p.sha256 AS pkg_sha256, p.type AS pkg_type, "
            "(CASE "
            "   WHEN p.type = 'plugin' THEN "
            "     (p.sha256 IS NOT NULL AND i.installed_sha IS NOT NULL "
            "      AND i.installed_sha != p.sha256) "
            "   ELSE "
            "     (i.version_id IS NOT NULL "
            "      AND p.current_version_id IS NOT NULL "
            "      AND i.version_id != p.current_version_id) "
            " END) AS outdated "
            "FROM agent_installations i "
            "JOIN agents a ON a.agent_id = i.agent_id "
            "JOIN packages p ON p.name = i.package_name "
            "LEFT JOIN package_versions v ON v.id = i.version_id "
            "WHERE i.package_name = ? "
            "ORDER BY a.hostname",
            (package_name,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def has_pending_action(
    agent_id: str, package_name: str, action: str | None = None,
) -> dict | None:
    """Liefert action_log-Eintrag wenn fuer (agent, package[, action]) eine
    pending/running Aktion existiert. None sonst.

    Wird vor Dispatch genutzt um Doppelt-Klick / Re-Dispatch zu verhindern.
    Aktionen die laenger als 30 min running sind, werden ignoriert (gelten
    als stale — das ist die Recovery-Frist; der Workflow-Timeout-Job kuemmert
    sich um echtes Cleanup).
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        # Pending/Running: nur juenger als 30 min dedup-relevant (alte stuck-Entries
        # ignorieren). Queued: ohne Zeitlimit — solange der Eintrag wartet, neuer
        # Klick = 409, sonst entstehen Duplicate-Queues.
        if action:
            sql = (
                "SELECT id, status, action, created_at FROM action_log "
                "WHERE agent_id = ? AND package_name = ? AND action = ? "
                "AND (status = 'queued' OR "
                "     (status IN ('pending','running') AND created_at > datetime('now', '-30 minutes'))) "
                "ORDER BY id DESC LIMIT 1"
            )
            params = (agent_id, package_name, action)
        else:
            sql = (
                "SELECT id, status, action, created_at FROM action_log "
                "WHERE agent_id = ? AND package_name = ? "
                "AND (status = 'queued' OR "
                "     (status IN ('pending','running') AND created_at > datetime('now', '-30 minutes'))) "
                "ORDER BY id DESC LIMIT 1"
            )
            params = (agent_id, package_name)
        async with db.execute(sql, params) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def agent_has_inflight_install(agent_id: str) -> bool:
    """True wenn der Agent gerade eine Installer-Operation in Arbeit hat
    (install/upgrade/uninstall mit status pending/running). Dient der
    Serialisierung: nur EIN Installer-Op gleichzeitig pro Agent — parallele
    winget/MSI deadlocken sonst am globalen Windows-Installer-Lock
    (_MSIExecute), bleiben ewig haengen und schicken nie einen Callback.
    Stuck-Eintraege werden vom _action_log_watchdog (60min) auf error
    gesetzt und geben den Slot damit wieder frei."""
    # downgrade/reinstall gehoeren dazu: ein Downgrade ist uninstall + install
    # und haengt genauso am _MSIExecute-Lock.
    ph = ",".join("?" * len(INSTALLER_ACTIONS))
    async with _db() as db:
        async with db.execute(
            "SELECT 1 FROM action_log "
            f"WHERE agent_id = ? AND action IN ({ph}) "
            "AND status IN ('pending','running') "
            "AND completed_at IS NULL LIMIT 1",
            (agent_id, *INSTALLER_ACTIONS),
        ) as cur:
            return (await cur.fetchone()) is not None


async def get_outdated_plugin_agents(package_name: str) -> list[dict]:
    """Plugin-Variante: Agents die ein Plugin installiert haben, aber mit
    einem alten sha256 (sprich: Admin hat eine neue Version hochgeladen)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT i.agent_id, i.installed_sha, i.installed_at, "
            "a.hostname, a.last_seen "
            "FROM agent_installations i "
            "JOIN agents a ON a.agent_id = i.agent_id "
            "JOIN packages p ON p.name = i.package_name "
            "WHERE i.package_name = ? "
            "AND p.type = 'plugin' "
            "AND p.sha256 IS NOT NULL "
            "AND (i.installed_sha IS NULL OR i.installed_sha != p.sha256) "
            "ORDER BY a.hostname",
            (package_name,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_outdated_extension_agents(package_name: str) -> list[dict]:
    """Extension-Variante: Agents mit ausgerollter Policy-Version (installed_sha)
    die nicht der aktuellen ext_version entspricht (Re-Upload mit hoeherer
    Version)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT i.agent_id, i.installed_sha, i.installed_at, "
            "a.hostname, a.last_seen "
            "FROM agent_installations i "
            "JOIN agents a ON a.agent_id = i.agent_id "
            "JOIN packages p ON p.name = i.package_name "
            "WHERE i.package_name = ? "
            "AND p.type = 'extension' "
            "AND p.ext_version IS NOT NULL "
            "AND (i.installed_sha IS NULL OR i.installed_sha != p.ext_version) "
            "ORDER BY a.hostname",
            (package_name,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_outdated_agents_for_package(package_name: str) -> list[dict]:
    """Agents die dieses Paket installiert haben, aber NICHT auf der current Version.
    Wird für 'Update pushen' gebraucht."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT i.agent_id, i.version_id, i.installed_at, "
            "a.hostname, a.last_seen, "
            "v.version_label "
            "FROM agent_installations i "
            "JOIN agents a ON a.agent_id = i.agent_id "
            "JOIN packages p ON p.name = i.package_name "
            "LEFT JOIN package_versions v ON v.id = i.version_id "
            "WHERE i.package_name = ? "
            "AND p.current_version_id IS NOT NULL "
            "AND (i.version_id IS NULL OR i.version_id != p.current_version_id) "
            "ORDER BY a.hostname",
            (package_name,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_agent_installation_summaries() -> dict[str, dict]:
    """Bulk-Variante von get_agent_installation_summary fuer die
    Distributions-Liste: EINE Query statt eine pro custom/plugin-Paket.
    Map package_name → {total, current, outdated, unknown}."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT i.package_name, "
            "COUNT(*) AS total, "
            "SUM(CASE "
            "      WHEN p.type IN ('plugin','extension') THEN "
            "        (CASE WHEN i.installed_sha IS NULL THEN 1 ELSE 0 END) "
            "      ELSE "
            "        (CASE WHEN i.version_id IS NULL THEN 1 ELSE 0 END) "
            "    END) AS unknown, "
            "SUM(CASE "
            "      WHEN p.type = 'plugin' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.sha256 IS NOT NULL "
            "                   AND i.installed_sha = p.sha256 "
            "              THEN 1 ELSE 0 END) "
            "      WHEN p.type = 'extension' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.ext_version IS NOT NULL "
            "                   AND i.installed_sha = p.ext_version "
            "              THEN 1 ELSE 0 END) "
            "      ELSE "
            "        (CASE WHEN i.version_id IS NOT NULL "
            "                   AND i.version_id = p.current_version_id "
            "              THEN 1 ELSE 0 END) "
            "    END) AS current, "
            "SUM(CASE "
            "      WHEN p.type = 'plugin' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.sha256 IS NOT NULL "
            "                   AND i.installed_sha != p.sha256 "
            "              THEN 1 ELSE 0 END) "
            "      WHEN p.type = 'extension' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.ext_version IS NOT NULL "
            "                   AND i.installed_sha != p.ext_version "
            "              THEN 1 ELSE 0 END) "
            "      ELSE "
            "        (CASE WHEN i.version_id IS NOT NULL "
            "                   AND p.current_version_id IS NOT NULL "
            "                   AND i.version_id != p.current_version_id "
            "              THEN 1 ELSE 0 END) "
            "    END) AS outdated "
            "FROM agent_installations i "
            "JOIN packages p ON p.name = i.package_name "
            "GROUP BY i.package_name",
        ) as cur:
            return {
                r["package_name"]: {
                    "total": r["total"] or 0,
                    "current": r["current"] or 0,
                    "outdated": r["outdated"] or 0,
                    "unknown": r["unknown"] or 0,
                }
                for r in await cur.fetchall()
            }


async def get_all_winget_state_versions() -> dict[str, list[dict]]:
    """Alle agent_winget_state-Zeilen als Map lower(winget_id) → Zeilen.
    Bulk-Quelle fuer die Distributions-Zaehler (eine Query statt N)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT winget_id, installed_version, available_version "
            "FROM agent_winget_state"
        ) as cur:
            out: dict[str, list[dict]] = {}
            for r in await cur.fetchall():
                out.setdefault((r["winget_id"] or "").lower(), []).append(dict(r))
            return out


async def get_all_choco_state_versions() -> dict[str, list[dict]]:
    """Analog get_all_winget_state_versions fuer agent_choco_state."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT choco_name, installed_version, available_version "
            "FROM agent_choco_state"
        ) as cur:
            out: dict[str, list[dict]] = {}
            for r in await cur.fetchall():
                out.setdefault((r["choco_name"] or "").lower(), []).append(dict(r))
            return out


async def get_version_labels(version_ids: list[int]) -> dict[int, str]:
    """Map version_id → version_label fuer eine Liste von IDs (eine Query)."""
    ids = [v for v in version_ids if v]
    if not ids:
        return {}
    placeholders = ",".join("?" * len(ids))
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT id, version_label FROM package_versions "
            f"WHERE id IN ({placeholders})",
            ids,
        ) as cur:
            return {r["id"]: r["version_label"] for r in await cur.fetchall()}


async def get_agent_installation_summary(package_name: str) -> dict:
    """Übersicht: total, current, outdated, unknown-Version.

    Plugin-Aware: bei type='plugin' wird outdated via sha256-Vergleich
    bestimmt (kein package_versions vorhanden)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT "
            "COUNT(*) AS total, "
            "SUM(CASE "
            "      WHEN p.type IN ('plugin','extension') THEN "
            "        (CASE WHEN i.installed_sha IS NULL THEN 1 ELSE 0 END) "
            "      ELSE "
            "        (CASE WHEN i.version_id IS NULL THEN 1 ELSE 0 END) "
            "    END) AS unknown, "
            "SUM(CASE "
            "      WHEN p.type = 'plugin' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.sha256 IS NOT NULL "
            "                   AND i.installed_sha = p.sha256 "
            "              THEN 1 ELSE 0 END) "
            "      WHEN p.type = 'extension' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.ext_version IS NOT NULL "
            "                   AND i.installed_sha = p.ext_version "
            "              THEN 1 ELSE 0 END) "
            "      ELSE "
            "        (CASE WHEN i.version_id IS NOT NULL "
            "                   AND i.version_id = p.current_version_id "
            "              THEN 1 ELSE 0 END) "
            "    END) AS current, "
            "SUM(CASE "
            "      WHEN p.type = 'plugin' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.sha256 IS NOT NULL "
            "                   AND i.installed_sha != p.sha256 "
            "              THEN 1 ELSE 0 END) "
            "      WHEN p.type = 'extension' THEN "
            "        (CASE WHEN i.installed_sha IS NOT NULL "
            "                   AND p.ext_version IS NOT NULL "
            "                   AND i.installed_sha != p.ext_version "
            "              THEN 1 ELSE 0 END) "
            "      ELSE "
            "        (CASE WHEN i.version_id IS NOT NULL "
            "                   AND p.current_version_id IS NOT NULL "
            "                   AND i.version_id != p.current_version_id "
            "              THEN 1 ELSE 0 END) "
            "    END) AS outdated "
            "FROM agent_installations i "
            "JOIN packages p ON p.name = i.package_name "
            "WHERE i.package_name = ?",
            (package_name,),
        ) as cur:
            row = await cur.fetchone()
            if not row:
                return {"total": 0, "current": 0, "outdated": 0, "unknown": 0}
            return {
                "total":    row["total"]    or 0,
                "current":  row["current"]  or 0,
                "outdated": row["outdated"] or 0,
                "unknown":  row["unknown"]  or 0,
            }


# ── Chocos Cache ──────────────────────────────────────────────────────────────

async def get_cached_chocos() -> list[str] | None:
    async with _db() as db:
        async with db.execute("SELECT COUNT(*) FROM chocos_cache") as cur:
            if (await cur.fetchone())[0] == 0:
                return None
        async with db.execute("SELECT name FROM chocos_cache ORDER BY name") as cur:
            return [r[0] for r in await cur.fetchall()]


async def save_chocos_cache(names: list[str]):
    async with _db() as db:
        await db.execute("DELETE FROM chocos_cache")
        await db.executemany("INSERT INTO chocos_cache (name) VALUES (?)", [(n,) for n in names])
        await db.commit()


# ── Agents ────────────────────────────────────────────────────────────────────

async def upsert_agent(agent_id: str, hostname: str):
    async with _db() as db:
        await db.execute("""
            INSERT INTO agents (agent_id, hostname, token_version)
            VALUES (?, ?, CAST(strftime('%s', 'now') AS INTEGER))
            ON CONFLICT(agent_id) DO UPDATE SET
                hostname  = excluded.hostname,
                last_seen = datetime('now')
        """, (agent_id, hostname))
        await db.commit()


async def get_agents() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.registered_at, a.last_seen, "
            "a.ring, a.logged_in_user, "
            "a.client_version, a.client_version_at, a.os_version, "
            "a.tray_uptime_s, a.last_telemetry_at, "
            "(b.agent_id IS NOT NULL) AS banned "
            "FROM agents a "
            "LEFT JOIN agent_blocklist b ON b.agent_id = a.agent_id "
            "ORDER BY a.hostname"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def set_agent_ring(agent_id: str, ring: int):
    """Setzt Ring-Nummer. Gueltige Werte: 1 (Canary), 2 (Pilot),
    3 (Produktion, Default). 0 ist Legacy, nicht mehr ueber UI setzbar."""
    if not isinstance(ring, int) or ring < 0 or ring > 9:
        raise ValueError(f"Invalid ring: {ring!r} (0..9)")
    async with _db() as db:
        await db.execute(
            "UPDATE agents SET ring = ? WHERE agent_id = ?",
            (ring, agent_id),
        )
        await db.commit()


async def get_agents_by_ring(ring: int | str) -> list[dict]:
    """Agents gefiltert nach Ring.

    Neue Semantik (v1.7.2):
      'all'   → alle Agents
      'prod'  → ring = 3 (Produktion, Final)
      'rings' → ring IN (1, 2) (Test-Ringe, vor Produktion)
      int N   → exakt ring = N
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        if ring == "all":
            where, params = "1=1", ()
        elif ring == "rings":
            where, params = "a.ring IN (1, 2)", ()
        elif ring == "prod":
            where, params = "a.ring = 3", ()
        else:
            where, params = "a.ring = ?", (int(ring),)
        async with db.execute(
            f"SELECT a.agent_id, a.hostname, a.last_seen, a.ring "
            f"FROM agents a WHERE {where} AND a.agent_id NOT IN "
            f"(SELECT agent_id FROM agent_blocklist) "
            f"ORDER BY a.hostname",
            params,
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_ring_counts() -> dict:
    """Wieviele Agents pro Ring. Returns {ring_1: N, ring_2: N, ring_3: N}."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT ring, COUNT(*) AS n FROM agents "
            "WHERE agent_id NOT IN (SELECT agent_id FROM agent_blocklist) "
            "GROUP BY ring ORDER BY ring"
        ) as cur:
            return {f"ring_{r['ring']}": r["n"] for r in await cur.fetchall()}


async def get_ring_overview() -> list[dict]:
    """Pro Ring: liste aller Agents drin, sortiert nach Hostname.

    Fuer Rollouts-Tab Ring-Ueberblick:
      [{ring: 1, agents: [{agent_id, hostname, last_seen}, ...]}, ...]
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.last_seen, a.ring "
            "FROM agents a "
            "WHERE a.agent_id NOT IN (SELECT agent_id FROM agent_blocklist) "
            "ORDER BY a.ring, a.hostname"
        ) as cur:
            rows = [dict(r) for r in await cur.fetchall()]
    by_ring: dict[int, list[dict]] = {}
    for r in rows:
        ring = r["ring"] if r["ring"] in (1, 2, 3) else 3
        by_ring.setdefault(ring, []).append(r)
    return [
        {"ring": n, "agents": by_ring.get(n, [])}
        for n in (1, 2, 3)
    ]


async def update_agent_seen(agent_id: str, hostname: str):
    """Aktualisiert last_seen für einen bekannten Agent (upsert-safe)."""
    async with _db() as db:
        await db.execute("""
            INSERT INTO agents (agent_id, hostname, token_version)
            VALUES (?, ?, CAST(strftime('%s', 'now') AS INTEGER))
            ON CONFLICT(agent_id) DO UPDATE SET
                hostname  = excluded.hostname,
                last_seen = datetime('now')
        """, (agent_id, hostname))
        await db.commit()


async def update_agent_user(agent_id: str, username: str):
    """Speichert den aktuell eingeloggten Windows-User fuer einen Agent."""
    async with _db() as db:
        await db.execute(
            "UPDATE agents SET logged_in_user = ? WHERE agent_id = ?",
            (username, agent_id),
        )
        await db.commit()


async def get_token_version(agent_id: str) -> int:
    """Aktuelle Token-Version für einen Agent. -1 wenn unbekannt: Tokens eines
    geloeschten Agents passen dann auf nichts mehr.

    Neu angelegte Agents starten bei der aktuellen Unix-Zeit (upsert_agent),
    nicht bei 1 — sonst wuerden nach Loeschen + Neu-Registrieren die alten
    Tokens (tv 1, 2, ...) wieder gueltig."""
    async with _db() as db:
        async with db.execute(
            "SELECT token_version FROM agents WHERE agent_id = ?", (agent_id,)
        ) as cur:
            row = await cur.fetchone()
            return row[0] if row else -1


async def bump_token_version(agent_id: str):
    """Erhöht die Token-Version → alle bisherigen JWTs für diesen Agent werden ungültig."""
    async with _db() as db:
        await db.execute(
            "UPDATE agents SET token_version = COALESCE(token_version, 1) + 1 WHERE agent_id = ?",
            (agent_id,),
        )
        await db.commit()


async def get_agent(agent_id: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, hostname, registered_at, last_seen, token_version, ring "
            "FROM agents WHERE agent_id = ?",
            (agent_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_agent_by_hostname(hostname: str) -> dict | None:
    """Case-insensitive Hostname-Lookup. Bei Mehrfach-Treffern: neuester last_seen."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, hostname, registered_at, last_seen, token_version, ring "
            "FROM agents WHERE LOWER(hostname) = LOWER(?) "
            "ORDER BY last_seen DESC, agent_id ASC LIMIT 1",
            (hostname,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_active_rollout_phases() -> dict[str, int]:
    """Map package_name → current_phase fuer alle aktiven Rollouts.
    Fuer Kiosk-Filter: zeigt einen Update nur wenn sein Ring erreicht ist."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT package_name, current_phase FROM rollouts WHERE status = 'active'"
        ) as cur:
            return {r["package_name"]: r["current_phase"] for r in await cur.fetchall()}


async def get_rollout_latest_per_package() -> dict[str, dict]:
    """Map package_name → letzter Rollout-Record (egal welcher Status).
    Fuer Staged-Overview: zeigt 'letzter Rollout vor 3d' bei fertigen
    Paketen."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM rollouts "
            "WHERE id IN (SELECT MAX(id) FROM rollouts GROUP BY package_name)"
        ) as cur:
            return {r["package_name"]: dict(r) for r in await cur.fetchall()}


async def get_package_error_counts() -> dict[str, int]:
    """Anzahl offener (un-acked) Fehler pro Paket. Fuer Rollout-Badge."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT last_action_package AS pkg, COUNT(*) AS n "
            "FROM agent_scan_meta "
            "WHERE last_action_error IS NOT NULL AND last_action_error != '' "
            "  AND (last_action_error_acked_at IS NULL OR last_action_error_acked_at = '') "
            "  AND last_action_package IS NOT NULL "
            "GROUP BY last_action_package"
        ) as cur:
            return {r["pkg"]: r["n"] for r in await cur.fetchall()}


async def get_package_agents_version_split(
    pkg_name: str, pkg_type: str, target_version: str | None,
) -> dict[str, dict]:
    """Pro Ring: wieviele Agents haben target vs. andere Version vs. missing.

    Gibt {ring:int → {total, on_target, on_old, missing, agents:[{agent_id,
    hostname, installed_version, ring}]}} zurueck. Ring 1/2/3 immer present.
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row

        # Alle nicht-gesperrten Agents mit Ring holen
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.ring, a.last_seen "
            "FROM agents a "
            "WHERE a.agent_id NOT IN (SELECT agent_id FROM agent_blocklist) "
            "ORDER BY a.hostname"
        ) as cur:
            all_agents = [dict(r) for r in await cur.fetchall()]

        # Installed-Version pro Agent fuer dieses Paket.
        # Choco-CLI persistiert IDs in lowercase, der Admin kann den
        # packages.name aber in beliebigem Case anlegen (Office365Business vs
        # office365business). COLLATE NOCASE entkoppelt den Vergleich vom Case
        # damit Rollout-Engine + Paket-Detail-Sicht den Match finden.
        installed_map: dict[str, str | None] = {}
        if pkg_type == "winget":
            async with db.execute(
                "SELECT agent_id, installed_version FROM agent_winget_state "
                "WHERE winget_id = ? COLLATE NOCASE", (pkg_name,),
            ) as cur:
                for r in await cur.fetchall():
                    installed_map[r["agent_id"]] = r["installed_version"]
        elif pkg_type == "choco":
            async with db.execute(
                "SELECT agent_id, installed_version FROM agent_choco_state "
                "WHERE choco_name = ? COLLATE NOCASE", (pkg_name,),
            ) as cur:
                for r in await cur.fetchall():
                    installed_map[r["agent_id"]] = r["installed_version"]
        else:  # custom
            async with db.execute(
                "SELECT ai.agent_id, pv.version_label "
                "FROM agent_installations ai "
                "LEFT JOIN package_versions pv ON pv.id = ai.version_id "
                "WHERE ai.package_name = ?", (pkg_name,),
            ) as cur:
                for r in await cur.fetchall():
                    installed_map[r["agent_id"]] = r["version_label"]

    out: dict[int, dict] = {1: None, 2: None, 3: None}
    for ring in (1, 2, 3):
        agents_in_ring = [a for a in all_agents if (a["ring"] or 3) == ring]
        on_target = on_old = missing = 0
        agent_items = []
        # Lokaler semver-equiv-Vergleich um Format-Drift (1.2 vs 1.2.0,
        # locale-Suffix) abzufangen. Lazy-import um aiosqlite-Module clean
        # zu halten.
        from winget_catalog import versions_equivalent as _ve
        for a in agents_in_ring:
            iv = installed_map.get(a["agent_id"])
            if not iv:
                state = "missing"
                missing += 1
            elif target_version and _ve(iv, target_version):
                state = "on_target"
                on_target += 1
            elif not target_version:
                # Ohne target_version koennen wir kein "old" sagen — alles
                # was installiert ist gilt als on_target (Best-Effort).
                state = "on_target"
                on_target += 1
            else:
                state = "on_old"
                on_old += 1
            agent_items.append({
                "agent_id":           a["agent_id"],
                "hostname":           a["hostname"],
                "ring":               ring,
                "last_seen":          a["last_seen"],
                "installed_version":  iv,
                "state":              state,
            })
        out[ring] = {
            "total":     on_target + on_old,  # nur Agents die das Paket haben
            "total_all": len(agents_in_ring),  # alle Agents im Ring
            "on_target": on_target,
            "on_old":    on_old,
            "missing":   missing,
            "agents":    agent_items,
        }
    return out


async def delete_agent(agent_id: str):
    """Löscht einen Agent komplett: agent_installations + install_log + agents.
    Tokens werden dadurch automatisch ungültig (get_token_version liefert fuer
    unbekannte Agents -1; ein neu registrierter Agent startet bei der Unix-Zeit).
    Eintrag im agent_blocklist (falls vorhanden) bleibt bestehen, damit ein
    bewusst gebannter Client nach Re-Register nicht wieder auftaucht."""
    async with _db() as db:
        await db.execute("DELETE FROM agent_installations WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agent_winget_state WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM winget_not_applicable WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agent_choco_state WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agent_scan_meta WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agent_winupdates WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agent_winupdate_meta WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agent_profiles WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agent_workflows WHERE agent_id = ?", (agent_id,))
        await db.execute("UPDATE action_log SET workflow_run_id = NULL WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM workflow_runs WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM install_log WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM action_log WHERE agent_id = ?", (agent_id,))
        await db.execute("DELETE FROM agents WHERE agent_id = ?", (agent_id,))
        await db.commit()


# ── Agent Blocklist (Bann) ────────────────────────────────────────────────────


async def is_agent_banned(agent_id: str) -> bool:
    async with _db() as db:
        async with db.execute(
            "SELECT 1 FROM agent_blocklist WHERE agent_id = ? LIMIT 1",
            (agent_id,),
        ) as cur:
            return (await cur.fetchone()) is not None


async def ban_agent(agent_id: str, hostname: str | None, banned_by: str, reason: str | None):
    """Setzt einen Agent auf die Blocklist (idempotent — überschreibt existing)."""
    async with _db() as db:
        await db.execute(
            "INSERT INTO agent_blocklist (agent_id, hostname, banned_by, reason) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "hostname = excluded.hostname, "
            "banned_by = excluded.banned_by, "
            "reason = excluded.reason, "
            "banned_at = datetime('now')",
            (agent_id, hostname, banned_by, reason),
        )
        await db.commit()


async def unban_agent(agent_id: str) -> bool:
    """Entfernt einen Agent von der Blocklist. Gibt True zurück wenn es einen
    Eintrag gab."""
    async with _db() as db:
        cur = await db.execute(
            "DELETE FROM agent_blocklist WHERE agent_id = ?", (agent_id,)
        )
        await db.commit()
        return cur.rowcount > 0


async def get_blocklist() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, hostname, banned_at, banned_by, reason "
            "FROM agent_blocklist ORDER BY banned_at DESC"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_blocked_agent_ids() -> set[str]:
    """Set aller gebannten agent_ids — für effizienten Bulk-Lookup."""
    async with _db() as db:
        async with db.execute("SELECT agent_id FROM agent_blocklist") as cur:
            return {r[0] for r in await cur.fetchall()}


# ── Install Log ────────────────────────────────────────────────────────────────

async def log_install(agent_id: str, hostname: str, package_name: str,
                      display_name: str, action: str):
    async with _db() as db:
        await db.execute(
            "INSERT INTO install_log (agent_id, hostname, package_name, display_name, action) VALUES (?,?,?,?,?)",
            (agent_id, hostname, package_name, display_name, action),
        )
        await db.commit()


async def get_install_log(agent_id: str | None = None, limit: int = 200) -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        if agent_id:
            async with db.execute(
                "SELECT ts, agent_id, hostname, package_name, display_name, action "
                "FROM install_log WHERE agent_id = ? ORDER BY id DESC LIMIT ?",
                (agent_id, limit),
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]
        else:
            async with db.execute(
                "SELECT ts, agent_id, hostname, package_name, display_name, action "
                "FROM install_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]


# ── Audit Log ─────────────────────────────────────────────────────────────────

async def log_request(method: str, path: str, client_ip: str, status: int, duration_ms: int,
                      actor: str | None = None):
    async with _db() as db:
        await db.execute(
            "INSERT INTO audit_log (method, path, client_ip, status, duration_ms, actor) "
            "VALUES (?,?,?,?,?,?)",
            (method, path, client_ip, status, duration_ms, actor),
        )
        await db.commit()


async def get_audit_log(limit: int = 200) -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT ts, method, path, client_ip, status, duration_ms, actor FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


# ── Settings ──────────────────────────────────────────────────────────────────

async def get_setting(key: str, default: str = "") -> str:
    """Lesen eines Runtime-Settings aus dem DB (sub-ms via Index)."""
    async with _db() as db:
        async with db.execute("SELECT value FROM settings WHERE key = ?", (key,)) as cur:
            row = await cur.fetchone()
            return row[0] if row and row[0] else default


async def get_all_settings() -> dict[str, str]:
    async with _db() as db:
        async with db.execute("SELECT key, value FROM settings") as cur:
            return {k: v for k, v in await cur.fetchall()}


async def set_setting(key: str, value: str):
    async with _db() as db:
        await db.execute("""
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
        """, (key, value))
        await db.commit()


async def set_settings_bulk(items: dict[str, str]):
    async with _db() as db:
        for k, v in items.items():
            await db.execute("""
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
            """, (k, v))
        await db.commit()


# ── Build Log ─────────────────────────────────────────────────────────────────

async def start_build_log(proxy_url: str, version: str) -> int:
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO build_log (status, proxy_url, version) VALUES ('running', ?, ?)",
            (proxy_url, version),
        )
        await db.commit()
        return cur.lastrowid


async def finish_build_log(
    build_id: int, status: str, log: str,
    setup_sha: str | None = None, tray_sha: str | None = None,
):
    """Schliesst einen Build-Log-Eintrag ab. Bei Erfolg + sha-Werten wird
    der Build automatisch als is_current markiert (alte Builds entmarken)."""
    async with _db() as db:
        await db.execute(
            "UPDATE build_log SET status = ?, log = ?, finished_at = datetime('now'), "
            "setup_sha = ?, tray_sha = ? WHERE id = ?",
            (status, log, setup_sha, tray_sha, build_id),
        )
        if status == "success":
            # Auto-mark dieses Build als current, alle anderen entmarken.
            await db.execute("UPDATE build_log SET is_current = 0")
            await db.execute(
                "UPDATE build_log SET is_current = 1 WHERE id = ?", (build_id,)
            )
        await db.commit()


async def get_current_build() -> dict | None:
    """Liefert den aktuell als 'is_current' markierten Build oder None.

    Quelle of truth fuer 'welche Tray-Version sollen Agents haben'.
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, started_at, finished_at, status, version, "
            "setup_sha, tray_sha "
            "FROM build_log WHERE is_current = 1 ORDER BY id DESC LIMIT 1"
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def set_current_build(build_id: int):
    """Manuell einen Build als current setzen (Admin-Override / Rollback)."""
    async with _db() as db:
        await db.execute("UPDATE build_log SET is_current = 0")
        await db.execute(
            "UPDATE build_log SET is_current = 1 WHERE id = ?", (build_id,)
        )
        await db.commit()


async def update_agent_telemetry(
    agent_id: str, *, client_version: str | None = None,
    os_version: str | None = None, tray_uptime_s: int | None = None,
):
    """Aktualisiert die Telemetrie-Felder eines Agents — wird vom
    /api/v1/health-Endpoint aufgerufen wenn der Tray-Client einen
    erweiterten Body schickt.

    Side-effect: wenn ein client_update-action_log fuer diesen Agent
    in Status `pending`/`running` haengt UND der gemeldete client_version
    die im action_log gespeicherte target_version erreicht hat, wird
    der Eintrag auto-completed (status=success). Das ist der
    Auto-Complete-Pfad fuer Tactical-Script-Triggers (output=forget).
    """
    sets: list[str] = []
    vals: list = []
    if client_version is not None:
        sets.append("client_version = ?")
        sets.append("client_version_at = datetime('now')")
        vals.append(client_version)
    if os_version is not None:
        sets.append("os_version = ?")
        vals.append(os_version)
    if tray_uptime_s is not None:
        sets.append("tray_uptime_s = ?")
        vals.append(int(tray_uptime_s))
    sets.append("last_telemetry_at = datetime('now')")
    if not sets:
        return
    vals.append(agent_id)
    async with _db() as db:
        await db.execute(
            f"UPDATE agents SET {', '.join(sets)} WHERE agent_id = ?",
            tuple(vals),
        )
        await db.commit()

    # Auto-Complete pending client_update wenn Version matched
    if client_version:
        try:
            import json as _json
            async with _db() as db:
                db.row_factory = aiosqlite.Row
                async with db.execute(
                    "SELECT id, metadata FROM action_log "
                    "WHERE agent_id = ? AND pkg_type = 'client_update' "
                    "AND status IN ('queued', 'pending', 'running')"
                    "ORDER BY id DESC LIMIT 1",
                    (agent_id,),
                ) as cur:
                    row = await cur.fetchone()
                if row:
                    target = ""
                    try:
                        meta = _json.loads(row["metadata"] or "{}")
                        target = (meta.get("target_version") or "").strip()
                    except Exception:
                        target = ""
                    if target and target == client_version:
                        await db.execute(
                            "UPDATE action_log SET status = 'success', "
                            "exit_code = 0, "
                            "completed_at = datetime('now'), "
                            "stdout = COALESCE(stdout, '') || "
                            "  CHAR(10) || ? "
                            "WHERE id = ?",
                            (
                                f"Auto-Complete via Telemetrie: Tray meldet client_version={client_version}",
                                row["id"],
                            ),
                        )
                        await db.commit()
        except Exception:
            pass


async def get_client_version_distribution() -> dict:
    """Aggregiert client_version ueber alle Agents — fuer Banner und Charts.

    Returns:
        {
          "by_version": {"2.3.0": 28, "2.2.0": 6, None: 3},
          "total": 37,
          "current": <count auf current_build>,
          "outdated": <count auf andere known versions>,
          "unknown": <count mit client_version=NULL>,
          "current_version": "2.3.0",
        }
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        # Get current build version
        async with db.execute(
            "SELECT version FROM build_log WHERE is_current = 1 ORDER BY id DESC LIMIT 1"
        ) as cur:
            cb = await cur.fetchone()
        current_version = cb["version"] if cb else None

        async with db.execute(
            "SELECT client_version, COUNT(*) AS n FROM agents "
            "GROUP BY client_version"
        ) as cur:
            rows = await cur.fetchall()

    by_version: dict[str | None, int] = {}
    total = 0
    current = 0
    outdated = 0
    unknown = 0
    for r in rows:
        v = r["client_version"]
        n = r["n"]
        by_version[v] = n
        total += n
        if v is None or v == "":
            unknown += n
        elif current_version and v == current_version:
            current += n
        else:
            outdated += n

    return {
        "by_version": by_version,
        "total": total,
        "current": current,
        "outdated": outdated,
        "unknown": unknown,
        "current_version": current_version,
    }


async def get_builds(limit: int = 10) -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, started_at, finished_at, status, proxy_url, version, "
            "substr(log, 1, 200) AS log_preview "
            "FROM build_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_build(build_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, started_at, finished_at, status, proxy_url, version, log "
            "FROM build_log WHERE id = ?",
            (build_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_latest_successful_build() -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, started_at, finished_at, status, proxy_url, version "
            "FROM build_log WHERE status = 'success' ORDER BY id DESC LIMIT 1"
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


# ── Admin Users ───────────────────────────────────────────────────────────────

_USER_COLS = (
    "id, username, display_name, email, password_hash, sso_provider, "
    "sso_subject, is_active, created_at, last_login, role"
)


async def get_admin_users() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_USER_COLS} FROM admin_users ORDER BY username"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_admin_user_by_username(username: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_USER_COLS} FROM admin_users WHERE username = ? COLLATE NOCASE",
            (username,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_admin_user_by_id(user_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_USER_COLS} FROM admin_users WHERE id = ?", (user_id,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_admin_user_by_sso(provider: str, subject: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_USER_COLS} FROM admin_users "
            f"WHERE sso_provider = ? AND sso_subject = ?",
            (provider, subject),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


# Gueltige Admin-UI-Rollen (messages seit v2.11: nur Mitteilungen + Zielgruppen)
ADMIN_ROLES = ("admin", "operator", "viewer", "messages")


async def create_admin_user(
    username: str,
    display_name: str | None,
    email: str | None,
    password_hash: str | None,
    sso_provider: str | None = None,
    sso_subject: str | None = None,
    is_active: bool = True,
    role: str = "admin",
) -> int:
    if role not in ADMIN_ROLES:
        raise ValueError(f"Invalid role: {role!r}")
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO admin_users (username, display_name, email, password_hash, "
            "sso_provider, sso_subject, is_active, role) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (username, display_name, email, password_hash, sso_provider, sso_subject,
             1 if is_active else 0, role),
        )
        await db.commit()
        return cur.lastrowid


async def update_admin_user(
    user_id: int,
    *,
    display_name: str | None = None,
    email: str | None = None,
    password_hash: str | None = None,
    is_active: bool | None = None,
    role: str | None = None,
):
    fields, values = [], []
    if display_name is not None:
        fields.append("display_name = ?")
        values.append(display_name)
    if email is not None:
        fields.append("email = ?")
        values.append(email)
    if password_hash is not None:
        fields.append("password_hash = ?")
        values.append(password_hash)
    if is_active is not None:
        fields.append("is_active = ?")
        values.append(1 if is_active else 0)
    if role is not None:
        if role not in ADMIN_ROLES:
            raise ValueError(f"Invalid role: {role!r}")
        fields.append("role = ?")
        values.append(role)
    if not fields:
        return
    values.append(user_id)
    async with _db() as db:
        await db.execute(
            f"UPDATE admin_users SET {', '.join(fields)} WHERE id = ?",
            values,
        )
        await db.commit()


async def delete_admin_user(user_id: int):
    async with _db() as db:
        await db.execute("DELETE FROM admin_users WHERE id = ?", (user_id,))
        await db.commit()


async def touch_admin_login(user_id: int):
    async with _db() as db:
        await db.execute(
            "UPDATE admin_users SET last_login = datetime('now') WHERE id = ?",
            (user_id,),
        )
        await db.commit()


async def count_active_admins() -> int:
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM admin_users WHERE is_active = 1"
        ) as cur:
            return (await cur.fetchone())[0]


async def count_active_admin_role() -> int:
    """Aktive User mit Rolle admin (Schutz gegen Aussperren)."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM admin_users WHERE is_active = 1 "
            "AND COALESCE(role, 'admin') = 'admin'"
        ) as cur:
            return (await cur.fetchone())[0]


# ── Admin Sessions ────────────────────────────────────────────────────────────

async def create_admin_session(
    token: str, user_id: int, expires_at: str, ip: str | None, user_agent: str | None
):
    async with _db() as db:
        await db.execute(
            "INSERT INTO admin_sessions (token, user_id, expires_at, ip, user_agent) "
            "VALUES (?, ?, ?, ?, ?)",
            (token, user_id, expires_at, ip, user_agent),
        )
        await db.commit()


async def get_admin_session(token: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT s.token, s.user_id, s.created_at, s.expires_at, s.last_active, "
            "s.ip, s.user_agent, "
            "u.username, u.display_name, u.email, u.is_active, u.sso_provider, u.role "
            "FROM admin_sessions s JOIN admin_users u ON u.id = s.user_id "
            "WHERE s.token = ?",
            (token,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def touch_admin_session(token: str):
    async with _db() as db:
        await db.execute(
            "UPDATE admin_sessions SET last_active = datetime('now') WHERE token = ?",
            (token,),
        )
        await db.commit()


async def delete_admin_session(token: str):
    async with _db() as db:
        await db.execute("DELETE FROM admin_sessions WHERE token = ?", (token,))
        await db.commit()


# ── Admin Invitations ─────────────────────────────────────────────────────────

_INV_COLS = (
    "i.id, i.token, i.role, i.email_hint, i.created_by, i.created_at, "
    "i.expires_at, i.accepted_at, i.accepted_user_id, i.revoked_at, "
    "c.username AS created_by_username, "
    "c.display_name AS created_by_display_name, "
    "a.username AS accepted_username, "
    "a.display_name AS accepted_display_name"
)


async def create_invitation(
    *,
    token: str,
    role: str,
    email_hint: str | None,
    created_by: int,
    expires_at: str,
) -> int:
    if role not in ADMIN_ROLES:
        raise ValueError(f"Invalid role: {role!r}")
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO admin_invitations (token, role, email_hint, created_by, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (token, role, email_hint, created_by, expires_at),
        )
        await db.commit()
        return cur.lastrowid


async def list_invitations() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_INV_COLS} FROM admin_invitations i "
            "LEFT JOIN admin_users c ON c.id = i.created_by "
            "LEFT JOIN admin_users a ON a.id = i.accepted_user_id "
            "ORDER BY i.created_at DESC, i.id DESC"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_invitation_by_id(inv_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_INV_COLS} FROM admin_invitations i "
            "LEFT JOIN admin_users c ON c.id = i.created_by "
            "LEFT JOIN admin_users a ON a.id = i.accepted_user_id "
            "WHERE i.id = ?",
            (inv_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_invitation_by_token(token: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_INV_COLS} FROM admin_invitations i "
            "LEFT JOIN admin_users c ON c.id = i.created_by "
            "LEFT JOIN admin_users a ON a.id = i.accepted_user_id "
            "WHERE i.token = ?",
            (token,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def revoke_invitation(inv_id: int) -> bool:
    """Setzt revoked_at nur wenn die Einladung noch offen ist (nicht akzeptiert,
    nicht widerrufen). Rueckgabe: True wenn was geaendert wurde."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE admin_invitations SET revoked_at = datetime('now') "
            "WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL",
            (inv_id,),
        )
        await db.commit()
        return cur.rowcount > 0


async def delete_invitation(inv_id: int):
    async with _db() as db:
        await db.execute("DELETE FROM admin_invitations WHERE id = ?", (inv_id,))
        await db.commit()


async def accept_invitation(inv_id: int, user_id: int) -> bool:
    """Atomarer Annahme-Vorgang: setzt accepted_at + accepted_user_id NUR wenn
    Einladung noch offen ist und nicht abgelaufen. Rueckgabe: True bei Erfolg."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE admin_invitations SET accepted_at = datetime('now'), "
            "accepted_user_id = ? "
            "WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL "
            "AND expires_at > datetime('now')",
            (user_id, inv_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def delete_user_sessions(user_id: int, keep_token: str | None = None):
    async with _db() as db:
        if keep_token:
            await db.execute(
                "DELETE FROM admin_sessions WHERE user_id = ? AND token != ?",
                (user_id, keep_token),
            )
        else:
            await db.execute("DELETE FROM admin_sessions WHERE user_id = ?", (user_id,))
        await db.commit()


# ── Admin API Tokens ──────────────────────────────────────────────────────────

_API_TOKEN_COLS_NO_HASH = (
    "t.id, t.user_id, t.label, t.scope, t.created_at, t.expires_at, "
    "t.last_used_at, t.revoked_at, "
    "u.username, u.display_name, u.is_active AS user_is_active, u.role"
)


async def create_admin_api_token(
    *,
    user_id: int,
    label: str | None,
    token_hash: str,
    scope: str,
    expires_at: str | None,
) -> int:
    if scope not in ("read", "full"):
        raise ValueError(f"Invalid scope: {scope!r}")
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO admin_api_tokens "
            "(user_id, label, token_hash, scope, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (user_id, label, token_hash, scope, expires_at),
        )
        await db.commit()
        return cur.lastrowid


async def get_admin_api_token_by_hash(token_hash: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_API_TOKEN_COLS_NO_HASH} FROM admin_api_tokens t "
            "JOIN admin_users u ON u.id = t.user_id "
            "WHERE t.token_hash = ?",
            (token_hash,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def touch_admin_api_token(token_id: int):
    async with _db() as db:
        await db.execute(
            "UPDATE admin_api_tokens SET last_used_at = datetime('now') "
            "WHERE id = ?",
            (token_id,),
        )
        await db.commit()


async def list_admin_api_tokens(user_id: int | None = None) -> list[dict]:
    """Liste der Tokens — ohne Hash, mit User-Info via JOIN.
    user_id=None liefert alle (Admin-Sicht), sonst nur die des Users."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        if user_id is None:
            async with db.execute(
                f"SELECT {_API_TOKEN_COLS_NO_HASH} FROM admin_api_tokens t "
                "JOIN admin_users u ON u.id = t.user_id "
                "ORDER BY t.id DESC"
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]
        async with db.execute(
            f"SELECT {_API_TOKEN_COLS_NO_HASH} FROM admin_api_tokens t "
            "JOIN admin_users u ON u.id = t.user_id "
            "WHERE t.user_id = ? ORDER BY t.id DESC",
            (user_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def revoke_admin_api_token(token_id: int) -> bool:
    async with _db() as db:
        cur = await db.execute(
            "UPDATE admin_api_tokens SET revoked_at = datetime('now') "
            "WHERE id = ? AND revoked_at IS NULL",
            (token_id,),
        )
        await db.commit()
        return cur.rowcount > 0


async def delete_admin_api_token(token_id: int) -> bool:
    async with _db() as db:
        cur = await db.execute(
            "DELETE FROM admin_api_tokens WHERE id = ?", (token_id,)
        )
        await db.commit()
        return cur.rowcount > 0


async def get_admin_api_token_by_id(token_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_API_TOKEN_COLS_NO_HASH} FROM admin_api_tokens t "
            "JOIN admin_users u ON u.id = t.user_id "
            "WHERE t.id = ?",
            (token_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def cleanup_expired_sessions():
    async with _db() as db:
        await db.execute(
            "DELETE FROM admin_sessions WHERE expires_at < datetime('now')"
        )
        await db.commit()


async def get_user_sessions(user_id: int) -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT token, created_at, expires_at, last_active, ip, user_agent "
            "FROM admin_sessions WHERE user_id = ? ORDER BY last_active DESC",
            (user_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


# ── Winget Packages ───────────────────────────────────────────────────────────


async def upsert_winget_package(
    name: str,
    display_name: str,
    category: str,
    publisher: str | None = None,
    version_pin: str | None = None,
    winget_scope: str = "auto",
):
    """Winget-Paket einfügen oder aktualisieren. `name` ist die winget
    PackageIdentifier (z. B. 'Mozilla.Firefox'). winget_scope steuert ob
    wir --scope machine erzwingen (=machine), per-user via run_as_user
    installieren (=user), oder ersteren versuchen mit run_as_user-Fallback
    (=auto, Default)."""
    async with _db() as db:
        await db.execute(
            """
            INSERT INTO packages (
                name, display_name, category, type,
                winget_publisher, version_pin, winget_scope
            )
            VALUES (?, ?, ?, 'winget', ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                display_name     = excluded.display_name,
                category         = excluded.category,
                type             = 'winget',
                winget_publisher = excluded.winget_publisher,
                version_pin      = excluded.version_pin,
                winget_scope     = excluded.winget_scope,
                updated_at       = datetime('now')
            """,
            (name, display_name, category, publisher, version_pin, winget_scope),
        )
        await db.commit()


async def update_package_auto_advance(name: str, auto: bool):
    async with _db() as db:
        await db.execute(
            "UPDATE packages SET auto_advance = ?, updated_at = datetime('now') WHERE name = ?",
            (1 if auto else 0, name),
        )
        await db.commit()


async def update_package_hidden(name: str, hidden):
    """hidden: int 0/1/2 (0=sichtbar, 1=nur installiert, 2=komplett aus).
    Akzeptiert auch bool (True→1) fuer backward-compat."""
    val = int(hidden) if not isinstance(hidden, bool) else (1 if hidden else 0)
    val = max(0, min(2, val))
    async with _db() as db:
        await db.execute(
            "UPDATE packages SET hidden_in_kiosk = ?, updated_at = datetime('now') WHERE name = ?",
            (val, name),
        )
        await db.commit()


async def update_package_staged(name: str, staged: bool):
    async with _db() as db:
        await db.execute(
            "UPDATE packages SET staged_rollout = ?, updated_at = datetime('now') WHERE name = ?",
            (1 if staged else 0, name),
        )
        await db.commit()


async def update_package_required(name: str, required: bool):
    async with _db() as db:
        await db.execute(
            "UPDATE packages SET required = ?, updated_at = datetime('now') WHERE name = ?",
            (1 if required else 0, name),
        )
        await db.commit()


async def update_package_notes(name: str, notes: str):
    async with _db() as db:
        await db.execute(
            "UPDATE packages SET notes = ?, updated_at = datetime('now') WHERE name = ?",
            (notes or None, name),
        )
        await db.commit()


async def get_required_packages() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_PKG_COLS}, required, notes "
            "FROM packages WHERE required = 1 ORDER BY display_name COLLATE NOCASE"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_compliance_overview() -> dict:
    """Pro required-Paket: auf welchen Agents installiert / fehlend.

    Returns:
      {
        required_packages: [{name, display_name, type, installed_count,
                             missing: [agent_id,hostname,...], total_agents}],
        fully_compliant_agents: N,
        noncompliant_agents: N,
      }
    """
    required = await get_required_packages()
    if not required:
        return {"required_packages": [], "fully_compliant_agents": 0, "noncompliant_agents": 0}

    all_agents = await get_agents()
    total_agents = len(all_agents)
    agent_map = {a["agent_id"]: a for a in all_agents}

    async with _db() as db:
        db.row_factory = aiosqlite.Row
        result_packages: list[dict] = []
        # Fuer Compliance-Summary je Agent
        missing_by_agent: dict[str, int] = {a["agent_id"]: 0 for a in all_agents}

        for pkg in required:
            ptype = pkg.get("type") or "choco"
            installed_ids: set[str] = set()
            if ptype == "winget":
                async with db.execute(
                    "SELECT agent_id FROM agent_winget_state "
                    "WHERE winget_id = ? COLLATE NOCASE",
                    (pkg["name"],),
                ) as cur:
                    installed_ids = {r["agent_id"] for r in await cur.fetchall()}
            elif ptype == "choco":
                async with db.execute(
                    "SELECT agent_id FROM agent_choco_state "
                    "WHERE choco_name = ? COLLATE NOCASE",
                    (pkg["name"],),
                ) as cur:
                    installed_ids = {r["agent_id"] for r in await cur.fetchall()}
            else:  # custom
                async with db.execute(
                    "SELECT agent_id FROM agent_installations WHERE package_name = ?",
                    (pkg["name"],),
                ) as cur:
                    installed_ids = {r["agent_id"] for r in await cur.fetchall()}

            missing = []
            for a in all_agents:
                if a["agent_id"] not in installed_ids:
                    missing.append({"agent_id": a["agent_id"], "hostname": a.get("hostname")})
                    missing_by_agent[a["agent_id"]] = missing_by_agent.get(a["agent_id"], 0) + 1

            result_packages.append({
                "name":            pkg["name"],
                "display_name":    pkg["display_name"],
                "type":            ptype,
                "installed_count": len(installed_ids),
                "total_agents":    total_agents,
                "missing":         missing,
            })

        fully_compliant = sum(1 for v in missing_by_agent.values() if v == 0)
        noncompliant = total_agents - fully_compliant

    return {
        "required_packages":       result_packages,
        "fully_compliant_agents":  fully_compliant,
        "noncompliant_agents":     noncompliant,
        "total_agents":            total_agents,
    }


async def update_winget_scope(name: str, scope: str):
    """Aendert nur das winget_scope-Feld eines existierenden Pakets."""
    if scope not in ("auto", "machine", "user"):
        raise ValueError(f"Invalid winget_scope: {scope!r}")
    async with _db() as db:
        await db.execute(
            "UPDATE packages SET winget_scope = ?, updated_at = datetime('now') "
            "WHERE name = ? AND type = 'winget'",
            (scope, name),
        )
        await db.commit()


async def update_winget_package(
    name: str,
    display_name: str,
    category: str,
    version_pin: str | None = None,
):
    async with _db() as db:
        await db.execute(
            """
            UPDATE packages
            SET display_name = ?, category = ?, version_pin = ?,
                updated_at = datetime('now')
            WHERE name = ? AND type = 'winget'
            """,
            (display_name, category, version_pin, name),
        )
        await db.commit()


async def set_version_pin(name: str, version: str | None):
    """Generischer Version-Pin-Setter fuer alle Pakettypen."""
    async with _db() as db:
        await db.execute(
            "UPDATE packages SET version_pin = ?, updated_at = datetime('now') WHERE name = ?",
            (version, name),
        )
        await db.commit()


async def get_choco_known_versions(choco_name: str) -> list[str]:
    """Alle bekannten Versionen eines choco-Pakets aus Fleet-Scan-Daten."""
    async with _db() as db:
        async with db.execute(
            "SELECT DISTINCT installed_version FROM agent_choco_state "
            "WHERE choco_name = ? COLLATE NOCASE AND installed_version IS NOT NULL "
            "UNION "
            "SELECT DISTINCT available_version FROM agent_choco_state "
            "WHERE choco_name = ? COLLATE NOCASE AND available_version IS NOT NULL",
            (choco_name, choco_name),
        ) as cur:
            rows = await cur.fetchall()
    versions = [r[0] for r in rows if r[0]]
    versions.sort(reverse=True)
    return versions


async def get_whitelisted_winget_ids() -> set[str]:
    """Set aller winget PackageIdentifier in der Whitelist — für Discovery-
    Filtering (zeige nur das was *nicht* whitelisted ist)."""
    async with _db() as db:
        async with db.execute(
            "SELECT name FROM packages WHERE type = 'winget'"
        ) as cur:
            return {r[0] for r in await cur.fetchall()}


# ── Agent Winget State ────────────────────────────────────────────────────────


async def replace_agent_winget_state(
    agent_id: str, rows: list[dict]
):
    """Atomarer Replace aller winget-State-Rows eines Agents.
    `rows` ist eine Liste von dicts mit den Keys
    `winget_id, installed_version, available_version, source`.
    Wird nach jedem Scan aufgerufen und ersetzt den kompletten State des Agents.

    Eine Version, die winget_not_applicable fuer diesen Agent fuehrt, gilt
    nicht als verfuegbar (available_version NULL): kein Kiosk-Angebot, kein
    Rollout-Ziel. Ein Eintrag, dessen Version nicht mehr angeboten wird (eine
    neuere ist da, oder gar keine), faellt dabei weg.
    """
    import winget_catalog  # lazy: kein Import-Zyklus beim Start
    async with _db() as db:
        marks: dict[str, str] = {}
        async with db.execute(
            "SELECT winget_id, version FROM winget_not_applicable WHERE agent_id = ?",
            (agent_id,),
        ) as cur:
            for wid, ver in await cur.fetchall():
                marks[str(wid).casefold()] = ver
        held: set[str] = set()

        def _available(r: dict):
            av = r.get("available_version")
            key = str(r["winget_id"]).casefold()
            if av and key in marks and winget_catalog.versions_equivalent(av, marks[key]):
                held.add(key)
                return None
            return av

        await db.execute(
            "DELETE FROM agent_winget_state WHERE agent_id = ?", (agent_id,)
        )
        if rows:
            await db.executemany(
                "INSERT INTO agent_winget_state "
                "(agent_id, winget_id, installed_version, available_version, source, scanned_at) "
                "VALUES (?, ?, ?, ?, ?, datetime('now'))",
                [
                    (
                        agent_id,
                        r["winget_id"],
                        r.get("installed_version"),
                        _available(r),
                        r.get("source"),
                    )
                    for r in rows
                ],
            )
        for key in marks.keys() - held:
            await db.execute(
                "DELETE FROM winget_not_applicable WHERE agent_id = ? AND winget_id = ? COLLATE NOCASE",
                (agent_id, key),
            )
        await db.commit()


async def mark_winget_not_applicable(agent_id: str, winget_id: str) -> str | None:
    """Merkt sich die gerade angebotene Version von winget_id als „passt nicht
    zu diesem System" fuer agent_id und nimmt das Angebot sofort zurueck
    (available_version NULL, bis zum naechsten Scan haelt es
    replace_agent_winget_state so). Gibt die Version zurueck, None wenn der
    Agent fuer das Paket gerade kein Update angeboten bekommt."""
    async with _db() as db:
        async with db.execute(
            "SELECT available_version FROM agent_winget_state "
            "WHERE agent_id = ? AND winget_id = ? COLLATE NOCASE",
            (agent_id, winget_id),
        ) as cur:
            row = await cur.fetchone()
        version = row[0] if row else None
        if not version:
            return None
        await db.execute(
            "INSERT INTO winget_not_applicable (agent_id, winget_id, version) VALUES (?, ?, ?) "
            "ON CONFLICT(agent_id, winget_id) DO UPDATE SET version = excluded.version, created_at = datetime('now')",
            (agent_id, winget_id, version),
        )
        await db.execute(
            "UPDATE agent_winget_state SET available_version = NULL "
            "WHERE agent_id = ? AND winget_id = ? COLLATE NOCASE",
            (agent_id, winget_id),
        )
        await db.commit()
        return version


async def get_agent_winget_state(agent_id: str) -> dict[str, dict]:
    """Liefert den aktuellen winget-State eines Agents als dict[winget_id → row]."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT winget_id, installed_version, available_version, source, scanned_at "
            "FROM agent_winget_state WHERE agent_id = ?",
            (agent_id,),
        ) as cur:
            return {r["winget_id"]: dict(r) for r in await cur.fetchall()}


async def upsert_scan_meta(
    agent_id: str,
    status: str,
    error: str | None = None,
):
    """
    Schreibt das Scan-Ergebnis in agent_scan_meta. Bei `status='ok'` wird
    consecutive_failures auf 0 zurückgesetzt, sonst inkrementiert.
    """
    async with _db() as db:
        if status == "ok":
            await db.execute(
                "INSERT INTO agent_scan_meta "
                "(agent_id, last_scan_at, last_status, last_error, consecutive_failures) "
                "VALUES (?, datetime('now'), 'ok', NULL, 0) "
                "ON CONFLICT(agent_id) DO UPDATE SET "
                "last_scan_at = datetime('now'), "
                "last_status = 'ok', "
                "last_error = NULL, "
                "consecutive_failures = 0",
                (agent_id,),
            )
        else:
            await db.execute(
                "INSERT INTO agent_scan_meta "
                "(agent_id, last_scan_at, last_status, last_error, consecutive_failures) "
                "VALUES (?, datetime('now'), ?, ?, 1) "
                "ON CONFLICT(agent_id) DO UPDATE SET "
                "last_scan_at = datetime('now'), "
                "last_status = excluded.last_status, "
                "last_error = excluded.last_error, "
                "consecutive_failures = consecutive_failures + 1",
                (agent_id, status, error),
            )
        await db.commit()


async def touch_scan_meta(agent_id: str):
    """Nur last_scan_at hochsetzen (fuer das Frontend-Polling). Der
    choco-Scan nutzt das, damit sein Erfolg nicht den Status/Fehlerzaehler
    des winget-Scans zuruecksetzt."""
    async with _db() as db:
        await db.execute(
            "INSERT INTO agent_scan_meta (agent_id, last_scan_at) "
            "VALUES (?, datetime('now')) "
            "ON CONFLICT(agent_id) DO UPDATE SET last_scan_at = datetime('now')",
            (agent_id,),
        )
        await db.commit()


async def get_scan_meta(agent_id: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, last_scan_at, last_status, last_error, "
            "consecutive_failures, last_action_error, last_action_at, "
            "last_action_package "
            "FROM agent_scan_meta WHERE agent_id = ?",
            (agent_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def upsert_action_result(
    agent_id: str,
    package_name: str,
    error: str | None,
    full_output: str | None = None,
    action: str | None = None,
):
    """Schreibt das Ergebnis einer User- oder Admin-Aktion (Install/Upgrade/
    Uninstall) in agent_scan_meta. error=None bedeutet Aktion erfolgreich,
    bei Erfolg wird last_action_error gelöscht. full_output ist der ganze
    stdout-Tail der Operation — landet in last_action_full_output und kann
    im Admin-UI ueber das Fehler-Detail-Modal geoeffnet werden."""
    # Output auf vernuenftiges Limit kuerzen — winget kann Megabytes Progress-
    # Bars rauspucken die wir nicht in der DB brauchen.
    if full_output and len(full_output) > 32_000:
        full_output = full_output[:16_000] + "\n[...]\n" + full_output[-16_000:]
    async with _db() as db:
        # Neue Aktion → Ack zuruecksetzen damit ein neuer Fehler (oder auch
        # ein Erfolgs-Reset) wieder im UI auftaucht. Sonst wuerde ein
        # gestern ack'd Agent stumm bleiben trotz frischem Problem.
        await db.execute(
            "INSERT INTO agent_scan_meta "
            "(agent_id, last_action_at, last_action_package, last_action_error, "
            " last_action_full_output, last_action_action, last_action_error_acked_at) "
            "VALUES (?, datetime('now'), ?, ?, ?, ?, NULL) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "last_action_at = datetime('now'), "
            "last_action_package = excluded.last_action_package, "
            "last_action_error = excluded.last_action_error, "
            "last_action_full_output = excluded.last_action_full_output, "
            "last_action_action = excluded.last_action_action, "
            "last_action_error_acked_at = NULL",
            (agent_id, package_name, error, full_output, action),
        )
        await db.commit()


async def get_last_action_output(agent_id: str) -> dict | None:
    """Liefert den vollen Output + Metadaten der letzten Aktion fuer einen Agent.
    Wird vom Admin-UI Fehler-Detail-Modal gerufen."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT last_action_at, last_action_package, last_action_action, "
            "       last_action_error, last_action_full_output "
            "FROM agent_scan_meta WHERE agent_id = ?",
            (agent_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_all_scan_meta() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, last_scan_at, last_status, last_error, consecutive_failures "
            "FROM agent_scan_meta"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_fleet_errors(limit: int = 200, include_acked: bool = False) -> list[dict]:
    """Alle Agents mit aktivem last_action_error, joined mit hostname.
    Fuer Home-Dashboard + Fleet-Error-Zentrale.

    Default: nur UN-acked Fehler (acked_at IS NULL). include_acked=True
    zeigt alles mit Flag."""
    where = "WHERE m.last_action_error IS NOT NULL AND m.last_action_error != ''"
    if not include_acked:
        where += " AND (m.last_action_error_acked_at IS NULL OR m.last_action_error_acked_at = '')"
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT m.agent_id, a.hostname, m.last_action_at, m.last_action_package, "
            f"       m.last_action_action, m.last_action_error, "
            f"       m.last_action_error_acked_at "
            f"FROM agent_scan_meta m "
            f"LEFT JOIN agents a ON a.agent_id = m.agent_id "
            f"{where} "
            f"ORDER BY m.last_action_at DESC LIMIT ?",
            (limit,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def count_rollout_error_agents(package_name: str, since: str) -> int:
    """Geraete, deren letzte abgeschlossene Aktion fuer dieses Paket seit
    `since` (Rollout-Start) ein unbestaetigter Fehler ist. Aus action_log
    statt agent_scan_meta: dort steht nur die LETZTE Aktion eines Geraets —
    ein spaeterer Erfolg mit einem anderen Paket wuerde den Fehler sonst
    verdecken, und Fehler von vor dem Rollout zaehlen nicht mit."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM ("
            "  SELECT status, error_acked_at, "
            "         ROW_NUMBER() OVER (PARTITION BY agent_id ORDER BY id DESC) AS rn "
            "  FROM action_log "
            "  WHERE package_name = ? AND created_at >= datetime(?) "
            "    AND status IN ('success', 'error', 'skipped')"
            ") WHERE rn = 1 AND status = 'error' AND error_acked_at IS NULL",
            (package_name, since),
        ) as cur:
            row = await cur.fetchone()
            return int(row[0] or 0) if row else 0


async def ack_agent_error(agent_id: str):
    """Markiert den letzten Fehler eines Agents als bestaetigt. Fehler-Text
    und -Output bleiben fuer Audit-Zwecke erhalten."""
    async with _db() as db:
        await db.execute(
            "UPDATE agent_scan_meta SET last_action_error_acked_at = datetime('now') "
            "WHERE agent_id = ?",
            (agent_id,),
        )
        # Auch die Fehler im Verlauf als bestaetigt markieren — das
        # Rollout-Fehler-Gate liest action_log (count_rollout_error_agents).
        await db.execute(
            "UPDATE action_log SET error_acked_at = datetime('now') "
            "WHERE agent_id = ? AND status = 'error' AND error_acked_at IS NULL",
            (agent_id,),
        )
        await db.commit()


async def ack_all_errors() -> int:
    """Bulk-Ack aller offenen Fehler. Gibt Count zurueck."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT COUNT(*) AS n FROM agent_scan_meta "
            "WHERE last_action_error IS NOT NULL AND last_action_error != '' "
            "AND (last_action_error_acked_at IS NULL OR last_action_error_acked_at = '')"
        ) as cur:
            count = (await cur.fetchone())["n"]
        await db.execute(
            "UPDATE agent_scan_meta SET last_action_error_acked_at = datetime('now') "
            "WHERE last_action_error IS NOT NULL AND last_action_error != '' "
            "AND (last_action_error_acked_at IS NULL OR last_action_error_acked_at = '')"
        )
        await db.execute(
            "UPDATE action_log SET error_acked_at = datetime('now') "
            "WHERE status = 'error' AND error_acked_at IS NULL"
        )
        await db.commit()
        return count


async def get_fleet_stats() -> dict:
    """Aggregierte Fleet-KPIs fuer das Home-Dashboard.

    Returns:
      {
        agents: {total, online, recent, banned},
        packages: {total, winget, choco, custom},
        outdated: {winget, choco, custom, total_edges},
        errors: {count_7d},
        installs: {today, last_7d},
      }
    """
    from datetime import datetime, timezone, timedelta
    now = datetime.now(timezone.utc)
    today_iso = now.date().isoformat()
    seven_days_ago = (now - timedelta(days=7)).isoformat(timespec='seconds')
    five_min_ago = (now - timedelta(minutes=5)).isoformat(timespec='seconds')
    day_ago = (now - timedelta(hours=24)).isoformat(timespec='seconds')

    async with _db() as db:
        db.row_factory = aiosqlite.Row

        # Agents
        async with db.execute("SELECT COUNT(*) AS n FROM agents") as cur:
            agents_total = (await cur.fetchone())["n"]
        async with db.execute(
            "SELECT COUNT(*) AS n FROM agents WHERE last_seen >= ?",
            (five_min_ago,),
        ) as cur:
            agents_online = (await cur.fetchone())["n"]
        async with db.execute(
            "SELECT COUNT(*) AS n FROM agents WHERE last_seen >= ?",
            (day_ago,),
        ) as cur:
            agents_recent = (await cur.fetchone())["n"]
        async with db.execute("SELECT COUNT(*) AS n FROM agent_blocklist") as cur:
            agents_banned = (await cur.fetchone())["n"]

        # Pakete
        async with db.execute(
            "SELECT type, COUNT(*) AS n FROM packages GROUP BY type"
        ) as cur:
            pkg_by_type = {r["type"]: r["n"] for r in await cur.fetchall()}
        pkg_total = sum(pkg_by_type.values())

        # Outdated edges
        async with db.execute(
            "SELECT COUNT(*) AS n FROM agent_winget_state aws "
            "JOIN packages p ON p.name = aws.winget_id "
            "JOIN agents a ON a.agent_id = aws.agent_id "
            "WHERE aws.available_version IS NOT NULL"
        ) as cur:
            outdated_winget = (await cur.fetchone())["n"]
        async with db.execute(
            "SELECT COUNT(*) AS n FROM agent_choco_state acs "
            "JOIN packages p ON p.name = acs.choco_name COLLATE NOCASE "
            "JOIN agents a ON a.agent_id = acs.agent_id "
            "WHERE acs.available_version IS NOT NULL"
        ) as cur:
            outdated_choco = (await cur.fetchone())["n"]
        # Custom: agent_installations wo version_id != package.current_version_id
        async with db.execute(
            "SELECT COUNT(*) AS n FROM agent_installations ai "
            "JOIN packages p ON p.name = ai.package_name "
            "JOIN agents a ON a.agent_id = ai.agent_id "
            "WHERE p.type = 'custom' AND p.current_version_id IS NOT NULL "
            "  AND ai.version_id IS NOT NULL "
            "  AND ai.version_id != p.current_version_id"
        ) as cur:
            outdated_custom = (await cur.fetchone())["n"]

        # Fehler letzte 7 Tage
        async with db.execute(
            "SELECT COUNT(*) AS n FROM agent_scan_meta "
            "WHERE last_action_error IS NOT NULL AND last_action_error != '' "
            "AND (last_action_error_acked_at IS NULL OR last_action_error_acked_at = '') "
            "AND last_action_at >= ?",
            (seven_days_ago,),
        ) as cur:
            errors_count = (await cur.fetchone())["n"]

        # Installs today / last 7d (aus install_log falls vorhanden)
        try:
            async with db.execute(
                "SELECT COUNT(*) AS n FROM install_log WHERE ts >= ?",
                (today_iso,),
            ) as cur:
                installs_today = (await cur.fetchone())["n"]
            async with db.execute(
                "SELECT COUNT(*) AS n FROM install_log WHERE ts >= ?",
                (seven_days_ago,),
            ) as cur:
                installs_7d = (await cur.fetchone())["n"]
        except Exception:
            installs_today = installs_7d = 0

    ring_counts = await get_ring_counts()

    return {
        "agents": {
            "total":   agents_total,
            "online":  agents_online,
            "recent":  agents_recent,
            "banned":  agents_banned,
            "rings":   ring_counts,
        },
        "packages": {
            "total":  pkg_total,
            "winget": pkg_by_type.get("winget", 0),
            "choco":  pkg_by_type.get("choco", 0),
            "custom": pkg_by_type.get("custom", 0),
        },
        "outdated": {
            "winget": outdated_winget,
            "choco":  outdated_choco,
            "custom": outdated_custom,
            "total":  outdated_winget + outdated_choco + outdated_custom,
        },
        "errors": {"count_7d": errors_count},
        "installs": {"today": installs_today, "last_7d": installs_7d},
    }


async def get_recent_installs(limit: int = 20) -> list[dict]:
    """Letzte Installs/Uninstalls fleet-weit fuer Dashboard-Widget."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        try:
            async with db.execute(
                "SELECT l.ts, l.agent_id, l.hostname, l.package_name, "
                "       l.display_name, l.action "
                "FROM install_log l "
                "ORDER BY l.ts DESC LIMIT ?",
                (limit,),
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]
        except Exception:
            return []


# ── Scheduled Jobs (Maintenance-Window dispatches) ─────────────────────────

async def create_scheduled_job(
    run_at: str, action_type: str, action_params: dict,
    description: str, created_by: int | None,
) -> int:
    import json as _json
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO scheduled_jobs "
            "(run_at, action_type, action_params, description, created_by) "
            "VALUES (?, ?, ?, ?, ?)",
            (run_at, action_type, _json.dumps(action_params), description, created_by),
        )
        await db.commit()
        return cur.lastrowid


async def get_scheduled_job(job_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM scheduled_jobs WHERE id = ?", (job_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def list_scheduled_jobs(status: str | None = None, limit: int = 100) -> list[dict]:
    where = "WHERE status = ?" if status else ""
    params = (status, limit) if status else (limit,)
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT * FROM scheduled_jobs {where} "
            f"ORDER BY run_at ASC LIMIT ?",
            params,
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def list_pending_scheduled_jobs() -> list[dict]:
    """Pending jobs fuer APScheduler-Wiederaufnahme beim Start."""
    return await list_scheduled_jobs(status="pending", limit=500)


async def update_scheduled_job_status(
    job_id: int, status: str, result: str | None = None,
):
    async with _db() as db:
        await db.execute(
            "UPDATE scheduled_jobs SET status = ?, executed_at = datetime('now'), "
            "result = ? WHERE id = ?",
            (status, result, job_id),
        )
        await db.commit()


async def cancel_scheduled_job(job_id: int):
    async with _db() as db:
        await db.execute(
            "UPDATE scheduled_jobs SET status = 'cancelled', "
            "executed_at = datetime('now') WHERE id = ? AND status = 'pending'",
            (job_id,),
        )
        await db.commit()


# ── Rollouts (phased rollout state machine) ─────────────────────────────────

class ActiveRolloutExists(Exception):
    """Schon ein active rollout fuer dieses Paket vorhanden."""


async def create_rollout(
    package_name: str, display_name: str, action: str,
    created_by: int | None, target_version: str | None = None,
) -> int:
    import json as _json
    try:
        async with _db() as db:
            cur = await db.execute(
                "INSERT INTO rollouts "
                "(package_name, display_name, action, current_phase, status, "
                " created_by, last_advanced_at, phase_history, target_version) "
                "VALUES (?, ?, ?, 1, 'active', ?, datetime('now'), ?, ?)",
                (package_name, display_name, action, created_by,
                 _json.dumps([]), target_version),
            )
            await db.commit()
            return cur.lastrowid
    except aiosqlite.IntegrityError as e:
        # idx_rollouts_one_active: schon ein active rollout fuer dieses Paket
        if "idx_rollouts_one_active" in str(e) or "UNIQUE" in str(e):
            raise ActiveRolloutExists(package_name) from e
        raise


async def get_rollout(rollout_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM rollouts WHERE id = ?", (rollout_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def list_rollouts_for_package(name: str, limit: int = 50) -> list[dict]:
    """Alle Rollouts eines Pakets, neueste zuerst. Fuer Per-Paket-Historie
    im Rollout-Details-Expand."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM rollouts WHERE package_name = ? "
            "ORDER BY created_at DESC LIMIT ?",
            (name, limit),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def list_rollouts(status: str | None = None, limit: int = 50) -> list[dict]:
    where = "WHERE status = ?" if status else "WHERE 1=1"
    params = (status, limit) if status else (limit,)
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT * FROM rollouts {where} "
            f"ORDER BY (status='active') DESC, created_at DESC LIMIT ?",
            params,
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def advance_rollout(rollout_id: int, phase_result: dict,
                          expected_phase: int | None = None) -> dict | None:
    """Naechste Phase — compare-and-swap gegen aktuelle Phase.

    Wenn expected_phase gesetzt ist: UPDATE greift nur wenn current_phase
    noch genau diesen Wert hat. Damit kann bei gleichzeitigem Klick von
    zwei Admins nicht von 1 auf 3 gesprungen werden — zweiter Aufruf
    laeuft ins Leere und bekommt None zurueck.

    Returns updated rollout oder None wenn Rollout weg, inaktiv oder
    Phase inzwischen weitergelaufen ist."""
    import json as _json
    r = await get_rollout(rollout_id)
    if not r or r["status"] != "active":
        return None
    if expected_phase is None:
        expected_phase = r["current_phase"]
    if r["current_phase"] != expected_phase:
        return None
    hist = []
    try:
        hist = _json.loads(r["phase_history"] or "[]")
    except Exception:
        hist = []
    hist.append({
        "phase": r["current_phase"],
        "at": phase_result.get("at"),
        **phase_result,
    })
    next_phase = r["current_phase"] + 1
    new_status = "done" if next_phase > 3 else "active"
    async with _db() as db:
        cur = await db.execute(
            "UPDATE rollouts SET current_phase = ?, status = ?, "
            "last_advanced_at = datetime('now'), phase_history = ? "
            "WHERE id = ? AND current_phase = ? AND status = 'active'",
            (next_phase, new_status, _json.dumps(hist), rollout_id, expected_phase),
        )
        await db.commit()
        if cur.rowcount == 0:
            # Race verloren — anderer Request hat advanced
            return None
    return await get_rollout(rollout_id)


async def cancel_rollout(rollout_id: int):
    async with _db() as db:
        await db.execute(
            "UPDATE rollouts SET status = 'cancelled', "
            "last_advanced_at = datetime('now') WHERE id = ? AND status = 'active'",
            (rollout_id,),
        )
        await db.commit()


async def get_top_outdated_packages(limit: int = 10) -> list[dict]:
    """Pakete mit den meisten outdated Clients — priorisierte Update-Liste."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        # Winget
        async with db.execute(
            "SELECT s.winget_id AS name, p.display_name, 'winget' AS type, COUNT(*) AS outdated "
            "FROM agent_winget_state s "
            "JOIN packages p ON p.name = s.winget_id "
            "WHERE s.available_version IS NOT NULL "
            "GROUP BY s.winget_id, p.display_name "
            "ORDER BY outdated DESC LIMIT ?",
            (limit,),
        ) as cur:
            wg = [dict(r) for r in await cur.fetchall()]
        # Choco
        async with db.execute(
            "SELECT s.choco_name AS name, p.display_name, 'choco' AS type, COUNT(*) AS outdated "
            "FROM agent_choco_state s "
            "JOIN packages p ON p.name = s.choco_name COLLATE NOCASE "
            "WHERE s.available_version IS NOT NULL "
            "GROUP BY s.choco_name, p.display_name "
            "ORDER BY outdated DESC LIMIT ?",
            (limit,),
        ) as cur:
            ch = [dict(r) for r in await cur.fetchall()]
    combined = wg + ch
    combined.sort(key=lambda r: r["outdated"], reverse=True)
    return combined[:limit]


async def get_pending_updates(agent_id: str | None = None) -> dict[str, list[dict]]:
    """Offene Updates pro Agent, nur aus der DB (kein RMM-Aufruf).

    Dieselben Quellen wie das Agent-Detail (routes.admin.get_agent_software):
      - winget: agent_winget_state mit available_version, ohne Pakete, die
        Windows selbst pflegt (is_os_managed). managed = in der Whitelist
        als winget-Paket, sonst ein nicht freigegebenes Programm (ad-hoc
        `winget upgrade --id`).
      - choco:  agent_choco_state mit available_version, nur freigegebene.
      - custom: agent_installations mit aelterer version_id als aktuell.
    Gesperrte Agents fehlen. Rueckgabe {agent_id: [item, ...]}, Items mit
    kind, name, package_name (None bei nicht freigegeben), winget_id,
    managed, staged, installed_version, available_version.
    """
    from winget_catalog import is_os_managed

    one = "AND x.agent_id = ? " if agent_id else ""
    args = (agent_id,) if agent_id else ()
    base = (
        "JOIN agents a ON a.agent_id = x.agent_id "
        "LEFT JOIN agent_blocklist b ON b.agent_id = x.agent_id "
    )
    out: dict[str, list[dict]] = {}

    def _add(aid: str, item: dict) -> None:
        out.setdefault(aid, []).append(item)

    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT x.agent_id, x.winget_id, x.installed_version, x.available_version, "
            "       p.display_name, COALESCE(p.type, 'choco') AS ptype, "
            "       COALESCE(p.staged_rollout, 0) AS staged "
            "FROM agent_winget_state x " + base +
            "LEFT JOIN packages p ON p.name = x.winget_id "
            "WHERE b.agent_id IS NULL "
            "  AND x.available_version IS NOT NULL AND x.available_version != '' " + one,
            args,
        ) as cur:
            for r in await cur.fetchall():
                wid = r["winget_id"]
                if is_os_managed(wid):
                    continue
                managed = r["display_name"] is not None and r["ptype"] == "winget"
                _add(r["agent_id"], {
                    "kind":              "winget",
                    "name":              (r["display_name"] if managed else None) or wid,
                    "package_name":      wid if managed else None,
                    "winget_id":         wid,
                    "managed":           managed,
                    "staged":            bool(r["staged"]) if managed else False,
                    "installed_version": r["installed_version"],
                    "available_version": r["available_version"],
                })

        async with db.execute(
            "SELECT x.agent_id, x.installed_version, x.available_version, "
            "       p.name AS package_name, p.display_name, "
            "       COALESCE(p.staged_rollout, 0) AS staged "
            "FROM agent_choco_state x " + base +
            "JOIN packages p ON p.name = x.choco_name COLLATE NOCASE "
            "             AND COALESCE(p.type, 'choco') = 'choco' "
            "WHERE b.agent_id IS NULL "
            "  AND x.available_version IS NOT NULL AND x.available_version != '' " + one,
            args,
        ) as cur:
            for r in await cur.fetchall():
                _add(r["agent_id"], {
                    "kind":              "choco",
                    "name":              r["display_name"] or r["package_name"],
                    "package_name":      r["package_name"],
                    "winget_id":         None,
                    "managed":           True,
                    "staged":            bool(r["staged"]),
                    "installed_version": r["installed_version"],
                    "available_version": r["available_version"],
                })

        async with db.execute(
            "SELECT x.agent_id, x.package_name, p.display_name, "
            "       COALESCE(p.staged_rollout, 0) AS staged, "
            "       v.version_label AS installed_label, cv.version_label AS current_label "
            "FROM agent_installations x " + base +
            "JOIN packages p ON p.name = x.package_name AND p.type = 'custom' "
            "LEFT JOIN package_versions v  ON v.id  = x.version_id "
            "LEFT JOIN package_versions cv ON cv.id = p.current_version_id "
            "WHERE b.agent_id IS NULL "
            "  AND x.version_id IS NOT NULL AND p.current_version_id IS NOT NULL "
            "  AND x.version_id != p.current_version_id " + one,
            args,
        ) as cur:
            for r in await cur.fetchall():
                _add(r["agent_id"], {
                    "kind":              "custom",
                    "name":              r["display_name"] or r["package_name"],
                    "package_name":      r["package_name"],
                    "winget_id":         None,
                    "managed":           True,
                    "staged":            bool(r["staged"]),
                    "installed_version": r["installed_label"],
                    "available_version": r["current_label"],
                })

    for items in out.values():
        items.sort(key=lambda i: (not i["managed"], (i["name"] or "").lower()))
    return out


async def get_open_action_counts() -> dict[str, int]:
    """Offene Aktionen (wartend oder laufend) pro Agent — fuer die
    Update-Uebersicht, damit eingereihte Updates sichtbar sind."""
    async with _db() as db:
        async with db.execute(
            "SELECT agent_id, COUNT(*) FROM action_log "
            "WHERE status IN ('queued', 'pending', 'running') "
            "GROUP BY agent_id"
        ) as cur:
            return {r[0]: r[1] for r in await cur.fetchall()}



# ── Windows-Updates (aus dem RMM, siehe winupdate_sync.py) ───────────────────

# Offen = freigegeben und nicht installiert: nur solche Updates installiert das
# RMM. Noch nicht freigegeben = gefunden, aber (noch) nicht freigegeben und
# nicht ignoriert; die Freigabe holt das RMM nach seiner Einstellung nach.
_WU_OPEN = "(w.installed = 0 AND w.action = 'approve')"
_WU_PENDING = "(w.installed = 0 AND COALESCE(w.action, '') NOT IN ('approve', 'ignore'))"
# Das RMM fuehrt manche KBs doppelt (zweite ID). Ein nicht freigegebener
# Eintrag zaehlt nur, wenn dieselbe KB auf dem Agent nicht schon freigegeben
# oder installiert ist.
_WU_UKEY = "COALESCE(NULLIF(w.kb, ''), w.title)"
_WU_PENDING_ONLY = (
    f"({_WU_PENDING} AND NOT EXISTS (SELECT 1 FROM agent_winupdates w2 "
    "WHERE w2.agent_id = w.agent_id "
    f"AND COALESCE(NULLIF(w2.kb, ''), w2.title) = {_WU_UKEY} "
    "AND (w2.installed = 1 OR w2.action = 'approve')))"
)
_WU_HOST_LABEL = "a.hostname || COALESCE(' (' || NULLIF(a.logged_in_user, '') || ')', '')"
_WU_SEV_RANK = (
    "CASE w.severity WHEN 'Critical' THEN 0 WHEN 'Important' THEN 1 "
    "WHEN 'Moderate' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END"
)


async def replace_agent_winupdates(agent_id: str, rows: list[dict]):
    """Ersetzt den Update-Stand eines Agents atomar und setzt den Abgleich
    auf ok. `rows`: dicts mit update_id, kb, title, severity, categories,
    installed, downloaded, action, result, date_installed, info_url.

    approved_at = wann Softshelf das Update zum ersten Mal als freigegeben
    gesehen hat (UTC). Bleibt ueber Abgleiche erhalten, solange die Freigabe
    besteht — Grundlage fuer "Termin verpasst"."""
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    async with _db() as db:
        async with db.execute(
            "SELECT update_id, approved_at FROM agent_winupdates "
            "WHERE agent_id = ? AND action = 'approve'",
            (agent_id,),
        ) as cur:
            approved_since = {r[0]: r[1] for r in await cur.fetchall()}
        await db.execute("DELETE FROM agent_winupdates WHERE agent_id = ?", (agent_id,))
        if rows:
            await db.executemany(
                "INSERT OR REPLACE INTO agent_winupdates "
                "(agent_id, update_id, kb, title, severity, categories, installed, "
                " downloaded, action, result, date_installed, info_url, approved_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        agent_id, r["update_id"], r.get("kb"), r.get("title"),
                        r.get("severity"), r.get("categories"),
                        1 if r.get("installed") else 0,
                        1 if r.get("downloaded") else 0,
                        r.get("action"), r.get("result"),
                        r.get("date_installed"), r.get("info_url"),
                        (approved_since.get(r["update_id"]) or now)
                        if r.get("action") == "approve" else None,
                    )
                    for r in rows
                ],
            )
        await db.execute(
            "INSERT INTO agent_winupdate_meta (agent_id, synced_at, status, error) "
            "VALUES (?, datetime('now'), 'ok', NULL) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "synced_at = excluded.synced_at, status = 'ok', error = NULL",
            (agent_id,),
        )
        await db.commit()


async def set_winupdate_sync_status(agent_id: str, status: str, error: str | None = None):
    """Abgleich fehlgeschlagen (forbidden/not_found/error). Der bisherige
    Update-Stand bleibt stehen."""
    async with _db() as db:
        await db.execute(
            "INSERT INTO agent_winupdate_meta (agent_id, synced_at, status, error) "
            "VALUES (?, datetime('now'), ?, ?) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "synced_at = excluded.synced_at, status = excluded.status, error = excluded.error",
            (agent_id, status, (error or "")[:300] or None),
        )
        await db.commit()


async def set_winupdate_policy(agent_id: str, policy: dict | None,
                               installed_at: str | None, tz: str | None):
    """Patch-Einstellung des RMM fuer den Agent merken (winupdate_sync.py)."""
    async with _db() as db:
        await db.execute(
            "INSERT INTO agent_winupdate_meta "
            "(agent_id, patch_policy, rmm_installed_at, rmm_timezone) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "patch_policy = excluded.patch_policy, "
            "rmm_installed_at = excluded.rmm_installed_at, "
            "rmm_timezone = excluded.rmm_timezone",
            (
                agent_id,
                json.dumps(policy, sort_keys=True) if policy else None,
                (installed_at or "")[:40] or None,
                (tz or "")[:64] or None,
            ),
        )
        await db.commit()


async def record_winupdate_action(agent_id: str, action: str, user: str | None):
    """Merkt die zuletzt ausgeloeste Aktion (scan/install) fuer die Anzeige."""
    async with _db() as db:
        await db.execute(
            "INSERT INTO agent_winupdate_meta (agent_id, action, action_at, action_by) "
            "VALUES (?, ?, datetime('now'), ?) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "action = excluded.action, action_at = excluded.action_at, "
            "action_by = excluded.action_by",
            (agent_id, action, user),
        )
        await db.commit()


async def get_winupdates_overview() -> list[dict]:
    """Pro registriertem, nicht gebanntem Agent: offene Updates nach
    Schweregrad, fehlgeschlagene, ignorierte, letzte Installation und
    Stand des Abgleichs."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.logged_in_user, a.last_seen, a.ring, "
            "m.synced_at, m.status AS sync_status, m.error AS sync_error, "
            "m.action, m.action_at, m.action_by, "
            "m.patch_policy, m.rmm_installed_at, m.rmm_timezone, "
            f"COALESCE(SUM(CASE WHEN {_WU_OPEN} THEN 1 ELSE 0 END), 0) AS open, "
            f"COUNT(DISTINCT CASE WHEN {_WU_PENDING_ONLY} THEN {_WU_UKEY} END) AS pending, "
            f"COALESCE(SUM(CASE WHEN {_WU_OPEN} THEN 1 ELSE 0 END), 0) AS approved_open, "
            f"MIN(CASE WHEN {_WU_OPEN} THEN w.approved_at END) AS approved_open_since, "
            f"COALESCE(SUM(CASE WHEN {_WU_OPEN} AND w.severity = 'Critical' THEN 1 ELSE 0 END), 0) AS critical, "
            f"COALESCE(SUM(CASE WHEN {_WU_OPEN} AND w.severity = 'Important' THEN 1 ELSE 0 END), 0) AS important, "
            f"COALESCE(SUM(CASE WHEN {_WU_OPEN} AND w.result = 'failed' THEN 1 ELSE 0 END), 0) AS failed, "
            "COALESCE(SUM(CASE WHEN w.installed = 0 AND w.action = 'ignore' THEN 1 ELSE 0 END), 0) AS ignored, "
            "MAX(CASE WHEN w.installed = 1 THEN w.date_installed END) AS last_installed "
            "FROM agents a "
            "LEFT JOIN agent_winupdate_meta m ON m.agent_id = a.agent_id "
            "LEFT JOIN agent_winupdates w ON w.agent_id = a.agent_id "
            "WHERE a.agent_id NOT IN (SELECT agent_id FROM agent_blocklist) "
            "GROUP BY a.agent_id "
            "ORDER BY a.hostname COLLATE NOCASE"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_agent_winupdates(agent_id: str) -> list[dict]:
    """Alle Updates eines Agents: offene zuerst (nach Schweregrad), dann
    ignorierte, dann installierte (neueste zuerst)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT w.update_id, w.kb, w.title, w.severity, w.categories, "
            "w.installed, w.downloaded, w.action, w.result, w.date_installed, w.info_url, "
            "w.approved_at "
            "FROM agent_winupdates w WHERE w.agent_id = ? "
            "ORDER BY w.installed, (COALESCE(w.action, '') = 'ignore'), "
            f"{_WU_SEV_RANK}, w.date_installed DESC, w.kb",
            (agent_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_winupdate_meta(agent_id: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM agent_winupdate_meta WHERE agent_id = ?", (agent_id,)
        ) as cur:
            r = await cur.fetchone()
            return dict(r) if r else None


async def get_winupdates_by_kb() -> list[dict]:
    """Offene Updates ueber die Flotte, gruppiert nach KB (ohne KB: Titel):
    auf wie vielen Rechnern freigegeben und offen (agents/hosts), davon
    fehlgeschlagen, auf wie vielen noch nicht freigegeben (pending/
    pending_hosts)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_WU_UKEY} AS ukey, "
            f"MAX(w.kb) AS kb, MAX(w.title) AS title, MIN({_WU_SEV_RANK}) AS sev_rank, "
            f"COUNT(DISTINCT CASE WHEN {_WU_OPEN} THEN w.agent_id END) AS agents, "
            f"COUNT(DISTINCT CASE WHEN {_WU_OPEN} AND w.result = 'failed' THEN w.agent_id END) AS failed, "
            f"COUNT(DISTINCT CASE WHEN {_WU_PENDING_ONLY} THEN w.agent_id END) AS pending, "
            # Benutzer in Klammern hinter dem Rechner; Windows-Benutzernamen
            # enthalten kein Komma, der Split unten bleibt eindeutig.
            f"GROUP_CONCAT(DISTINCT CASE WHEN {_WU_OPEN} THEN {_WU_HOST_LABEL} END) AS hosts, "
            f"GROUP_CONCAT(DISTINCT CASE WHEN {_WU_PENDING_ONLY} THEN {_WU_HOST_LABEL} END) AS pending_hosts "
            "FROM agent_winupdates w "
            "JOIN agents a ON a.agent_id = w.agent_id "
            f"WHERE ({_WU_OPEN} OR {_WU_PENDING_ONLY}) "
            "AND w.agent_id NOT IN (SELECT agent_id FROM agent_blocklist) "
            "GROUP BY ukey "
            "ORDER BY agents DESC, pending DESC, sev_rank, ukey"
        ) as cur:
            out = []
            for r in await cur.fetchall():
                d = dict(r)
                d["severity"] = ["Critical", "Important", "Moderate", "Low", None][d.pop("sev_rank")]
                for k in ("hosts", "pending_hosts"):
                    d[k] = sorted(d[k].split(","), key=str.lower) if d[k] else []
                out.append(d)
            return out


async def get_winupdate_last_sync() -> dict | None:
    """Der zuletzt abgeglichene Agent — Grundlage fuer 'Berechtigung fehlt'
    und 'Stand von' im Tab."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, synced_at, status, error FROM agent_winupdate_meta "
            "WHERE synced_at IS NOT NULL ORDER BY synced_at DESC LIMIT 1"
        ) as cur:
            r = await cur.fetchone()
            return dict(r) if r else None

async def get_inventory_scan_agents() -> list[dict]:
    """
    Alle registrierten, nicht gebannten Agents mit dem Stand der laufenden
    Inventur. Welche davon gerade online und faellig sind, entscheidet
    `inventory_scan.py` (Online-Status kommt aus dem RMM, nicht aus der DB).
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, m.auto_scan_at, "
            "       COALESCE(m.auto_scan_failures, 0) AS auto_scan_failures "
            "FROM agents a "
            "LEFT JOIN agent_scan_meta m ON m.agent_id = a.agent_id "
            "LEFT JOIN agent_blocklist b ON b.agent_id = a.agent_id "
            "WHERE b.agent_id IS NULL"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def record_auto_scan(agent_id: str, ok: bool):
    """Haelt fest, dass die laufende Inventur diesen Agent gerade versucht
    hat. ok=True setzt den Fehlerzaehler zurueck, sonst +1."""
    async with _db() as db:
        await db.execute(
            "INSERT INTO agent_scan_meta (agent_id, auto_scan_at, auto_scan_failures) "
            "VALUES (?, datetime('now'), ?) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "auto_scan_at = datetime('now'), "
            "auto_scan_failures = CASE WHEN ? THEN 0 "
            "                     ELSE COALESCE(auto_scan_failures, 0) + 1 END",
            (agent_id, 0 if ok else 1, 1 if ok else 0),
        )
        await db.commit()


async def reset_scan_failures(agent_id: str):
    """Setzt die Fehlerzaehler auf 0 — wird vom manuellen Re-Scan-Button
    aufgerufen, damit ein Agent mit vielen Fehlversuchen wieder im normalen
    Takt der laufenden Inventur landet."""
    async with _db() as db:
        await db.execute(
            "UPDATE agent_scan_meta SET consecutive_failures = 0, "
            "auto_scan_failures = 0 WHERE agent_id = ?",
            (agent_id,),
        )
        await db.commit()


# ── Discovery (Fleet) ─────────────────────────────────────────────────────────


async def query_winget_discovery() -> list[dict]:
    """
    Liefert alle winget-IDs die irgendwo in der Flotte installiert sind,
    aber NICHT in der packages-Whitelist. Sortiert nach Install-Count
    absteigend.
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT s.winget_id, "
            "       COUNT(DISTINCT s.agent_id) AS install_count, "
            "       MAX(s.installed_version) AS sample_version "
            "FROM agent_winget_state s "
            "LEFT JOIN packages p "
            "  ON p.name = s.winget_id AND p.type = 'winget' "
            "WHERE p.name IS NULL "
            "GROUP BY s.winget_id "
            "ORDER BY install_count DESC, s.winget_id ASC"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_winget_discovery_count() -> int:
    """Anzahl distincter winget-IDs in der Flotte ohne Whitelist-Match.
    Wird vom Header-Banner einmal pro Page-Load abgerufen."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(DISTINCT s.winget_id) "
            "FROM agent_winget_state s "
            "LEFT JOIN packages p "
            "  ON p.name = s.winget_id AND p.type = 'winget' "
            "WHERE p.name IS NULL"
        ) as cur:
            return (await cur.fetchone())[0] or 0


async def query_software_discovery() -> list[dict]:
    """
    Bonus-Discovery: liefert alle Tactical-software-scan Display-Namen aus
    dem discovery_enrichment Cache, gefiltert auf Einträge mit install_count > 0
    UND nicht-whitelisted winget_id (oder gar keine winget_id zugewiesen).
    Reihenfolge: install_count desc, dann confidence (high zuerst).
    """
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT e.display_name, e.winget_id, e.confidence, e.install_count, e.checked_at "
            "FROM discovery_enrichment e "
            "LEFT JOIN packages p "
            "  ON p.name = e.winget_id AND p.type = 'winget' "
            "WHERE e.install_count > 0 "
            "  AND p.name IS NULL "
            "ORDER BY e.install_count DESC, "
            "         CASE e.confidence "
            "           WHEN 'high'   THEN 0 "
            "           WHEN 'medium' THEN 1 "
            "           WHEN 'low'    THEN 2 "
            "           ELSE 3 END, "
            "         e.display_name"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


# ── Discovery Enrichment Cache ────────────────────────────────────────────────


async def upsert_enrichment(
    display_name: str,
    winget_id: str | None,
    confidence: str,
    install_count: int,
):
    """
    Schreibt einen Enrichment-Cache-Eintrag. Wird vom täglichen
    enrichment Job aufgerufen — install_count ist die Anzahl Agents in
    der Flotte auf denen dieser Display-Name aktuell installiert ist.
    """
    async with _db() as db:
        await db.execute(
            "INSERT INTO discovery_enrichment "
            "(display_name, winget_id, confidence, install_count, checked_at) "
            "VALUES (?, ?, ?, ?, datetime('now')) "
            "ON CONFLICT(display_name) DO UPDATE SET "
            "winget_id = excluded.winget_id, "
            "confidence = excluded.confidence, "
            "install_count = excluded.install_count, "
            "checked_at = datetime('now')",
            (display_name, winget_id, confidence, install_count),
        )
        await db.commit()


async def get_enrichment(display_name: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT display_name, winget_id, confidence, install_count, checked_at "
            "FROM discovery_enrichment WHERE display_name = ?",
            (display_name,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def reset_enrichment_counts():
    """Setzt alle install_count auf 0. Wird am Anfang jedes enrichment
    Job runs aufgerufen, danach werden die aktuellen Counts gesetzt — so
    fallen Display-Namen die nicht mehr in der Flotte sind aus der
    Discovery-Liste raus (install_count = 0)."""
    async with _db() as db:
        await db.execute("UPDATE discovery_enrichment SET install_count = 0")
        await db.commit()


async def cleanup_stale_enrichment(days: int = 30):
    """Löscht discovery_enrichment Einträge die länger als N Tage nicht
    mehr aktualisiert wurden UND install_count = 0 haben. Verhindert
    unbegrenztes DB-Wachstum durch Software die mal kurz drauf war und
    dann wieder verschwand."""
    async with _db() as db:
        await db.execute(
            "DELETE FROM discovery_enrichment "
            "WHERE install_count = 0 "
            "  AND checked_at < datetime('now', ?)",
            (f"-{days} days",),
        )
        await db.commit()


async def cleanup_winget_state_for_package(package_name: str):
    """Wird beim Disable eines winget-Pakets aufgerufen, um State-Rows zu
    entfernen die niemand mehr referenziert. Nicht strikt nötig — der State
    bleibt sonst im DB liegen und taucht beim nächsten Scan wieder auf —
    aber sauber."""
    async with _db() as db:
        await db.execute(
            "DELETE FROM agent_winget_state WHERE winget_id = ? COLLATE NOCASE",
            (package_name,),
        )
        await db.execute(
            "DELETE FROM winget_not_applicable WHERE winget_id = ? COLLATE NOCASE",
            (package_name,),
        )
        await db.commit()


# ── Agent Choco State ────────────────────────────────────────────────────────


async def replace_agent_choco_state(agent_id: str, rows: list[dict]):
    """Atomarer Replace aller choco-State-Rows eines Agents. `rows` ist eine
    Liste von dicts mit den Keys `choco_name, installed_version,
    available_version`. Wird nach jedem nightly oder targeted Choco-Scan
    aufgerufen."""
    async with _db() as db:
        await db.execute(
            "DELETE FROM agent_choco_state WHERE agent_id = ?", (agent_id,)
        )
        if rows:
            await db.executemany(
                "INSERT INTO agent_choco_state "
                "(agent_id, choco_name, installed_version, available_version, scanned_at) "
                "VALUES (?, ?, ?, ?, datetime('now'))",
                [
                    (
                        agent_id,
                        r["choco_name"],
                        r.get("installed_version"),
                        r.get("available_version"),
                    )
                    for r in rows
                ],
            )
        await db.commit()


async def get_agent_choco_state(agent_id: str) -> dict[str, dict]:
    """Liefert den aktuellen choco-State eines Agents als dict[choco_name → row].
    Wird vom packages.py /api/v1/packages und vom admin agent_software endpoint
    benutzt um installed_version / available_version pro choco-Paket
    deterministisch zu zeigen."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT choco_name, installed_version, available_version, scanned_at "
            "FROM agent_choco_state WHERE agent_id = ?",
            (agent_id,),
        ) as cur:
            return {r["choco_name"].lower(): dict(r) for r in await cur.fetchall()}


async def cleanup_choco_state_for_package(package_name: str):
    """Bei Disable eines choco-Pakets — analog zu winget. State bleibt sonst
    im DB liegen und kommt beim nächsten Scan wieder."""
    async with _db() as db:
        await db.execute(
            "DELETE FROM agent_choco_state WHERE choco_name = ? COLLATE NOCASE",
            (package_name,),
        )
        await db.commit()


async def get_agents_with_winget_package(winget_id: str) -> list[dict]:
    """Alle Agents die ein bestimmtes winget-Paket installiert haben, inkl.
    Version + last_seen. Für die Paket-Detail-Sicht im Admin-UI."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.last_seen, a.ring, a.logged_in_user, "
            "       s.installed_version, s.available_version, s.scanned_at "
            "FROM agent_winget_state s "
            "JOIN agents a ON a.agent_id = s.agent_id "
            "WHERE s.winget_id = ? COLLATE NOCASE "
            "ORDER BY a.hostname",
            (winget_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_agents_with_choco_package(choco_name: str) -> list[dict]:
    """Alle Agents die ein bestimmtes choco-Paket installiert haben, inkl.
    Version + last_seen."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.last_seen, a.ring, a.logged_in_user, "
            "       s.installed_version, s.available_version, s.scanned_at "
            "FROM agent_choco_state s "
            "JOIN agents a ON a.agent_id = s.agent_id "
            "WHERE s.choco_name = ? COLLATE NOCASE "
            "ORDER BY a.hostname",
            (choco_name,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


# ── Profile ────────────────────────────────────────────────────────────────────

async def list_profiles() -> list[dict]:
    """Alle Profile mit Paket-Count und Agent-Count fuer die Liste im Admin-UI."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT p.id, p.name, p.description, p.color, "
            "       p.auto_update, p.auto_update_at, "
            "       p.created_at, p.updated_at, "
            "       (SELECT COUNT(*) FROM profile_packages WHERE profile_id = p.id) AS package_count, "
            "       (SELECT COUNT(*) FROM agent_profiles  WHERE profile_id = p.id) AS agent_count "
            "FROM profiles p "
            "ORDER BY p.name COLLATE NOCASE"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_profile(profile_id: int) -> dict | None:
    """Detail eines Profils inkl. der zugewiesenen Pakete (in sort_order)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, name, description, color, auto_update, auto_update_at, "
            "       created_at, updated_at "
            "FROM profiles WHERE id = ?",
            (profile_id,),
        ) as cur:
            row = await cur.fetchone()
            if not row:
                return None
            profile = dict(row)
        async with db.execute(
            "SELECT pp.package_name, pp.version_pin, pp.sort_order, "
            "       p.display_name, p.type, p.category "
            "FROM profile_packages pp "
            "JOIN packages p ON p.name = pp.package_name "
            "WHERE pp.profile_id = ? "
            "ORDER BY pp.sort_order, pp.package_name",
            (profile_id,),
        ) as cur:
            profile["packages"] = [dict(r) for r in await cur.fetchall()]
        return profile


async def get_profile_by_name(name: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id FROM profiles WHERE name = ? COLLATE NOCASE", (name,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def create_profile(
    name: str,
    description: str,
    color: str | None = None,
    auto_update: bool = False,
) -> int:
    """Legt ein neues Profil an. Wirft IntegrityError wenn der Name schon existiert."""
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO profiles (name, description, color, auto_update) "
            "VALUES (?, ?, ?, ?)",
            (name, description or "", color, 1 if auto_update else 0),
        )
        await db.commit()
        return cur.lastrowid


async def update_profile_meta(
    profile_id: int,
    name: str | None = None,
    description: str | None = None,
    color: str | None = None,
    auto_update: bool | None = None,
):
    """Aktualisiert nur die Meta-Felder, NICHT die Pakete (das macht set_profile_packages)."""
    fields, params = [], []
    if name is not None:
        fields.append("name = ?"); params.append(name)
    if description is not None:
        fields.append("description = ?"); params.append(description)
    if color is not None:
        fields.append("color = ?"); params.append(color)
    if auto_update is not None:
        fields.append("auto_update = ?"); params.append(1 if auto_update else 0)
    if not fields:
        return
    fields.append("updated_at = datetime('now')")
    params.append(profile_id)
    async with _db() as db:
        await db.execute(
            f"UPDATE profiles SET {', '.join(fields)} WHERE id = ?",
            params,
        )
        await db.commit()


async def list_auto_update_profiles() -> list[dict]:
    """Alle Profile mit auto_update=1, fuer den nightly Job."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, name FROM profiles WHERE auto_update = 1 ORDER BY id"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def mark_profile_auto_update_run(profile_id: int):
    """Setzt auto_update_at = jetzt — wird vom Auto-Update-Job nach jedem Lauf
    pro Profil gesetzt damit die UI „letzter Lauf vor X Stunden" anzeigen kann."""
    async with _db() as db:
        await db.execute(
            "UPDATE profiles SET auto_update_at = datetime('now') WHERE id = ?",
            (profile_id,),
        )
        await db.commit()


async def delete_profile(profile_id: int):
    """Loescht das Profil. Cascades auf profile_packages und agent_profiles —
    aber NICHT auf installierte Pakete (das waere destruktiv)."""
    async with _db() as db:
        await db.execute("DELETE FROM profiles WHERE id = ?", (profile_id,))
        await db.commit()


async def set_profile_packages(
    profile_id: int,
    packages: list[dict],
) -> tuple[set[str], set[str]]:
    """Setzt die Paket-Liste eines Profils auf den uebergebenen Stand.

    Eingabe: list of {package_name, version_pin?, sort_order?}.
    Returns (added, removed) mit den Paketnamen die neu hinzugekommen bzw.
    rausgeflogen sind — fuer Auto-Propagation und Audit-Logging.
    """
    async with _db() as db:
        async with db.execute(
            "SELECT package_name FROM profile_packages WHERE profile_id = ?",
            (profile_id,),
        ) as cur:
            old = {r[0] for r in await cur.fetchall()}

        new = {p["package_name"] for p in packages}
        added = new - old
        removed = old - new

        await db.execute("DELETE FROM profile_packages WHERE profile_id = ?", (profile_id,))
        for idx, pkg in enumerate(packages):
            await db.execute(
                "INSERT INTO profile_packages (profile_id, package_name, version_pin, sort_order) "
                "VALUES (?, ?, ?, ?)",
                (profile_id, pkg["package_name"], pkg.get("version_pin"),
                 pkg.get("sort_order", idx)),
            )
        await db.execute(
            "UPDATE profiles SET updated_at = datetime('now') WHERE id = ?",
            (profile_id,),
        )
        await db.commit()
        return added, removed


async def list_agent_profiles(agent_id: str) -> list[dict]:
    """Alle Profile die einem Agent zugewiesen sind (mit Profil-Namen)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT p.id, p.name, p.description, p.color, ap.assigned_at, ap.assigned_by "
            "FROM agent_profiles ap "
            "JOIN profiles p ON p.id = ap.profile_id "
            "WHERE ap.agent_id = ? "
            "ORDER BY p.name COLLATE NOCASE",
            (agent_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_agents_for_profile(profile_id: int) -> list[dict]:
    """Alle Agents die ein bestimmtes Profil zugewiesen haben."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.last_seen, a.ring, ap.assigned_at "
            "FROM agent_profiles ap "
            "JOIN agents a ON a.agent_id = ap.agent_id "
            "WHERE ap.profile_id = ? "
            "ORDER BY a.hostname",
            (profile_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def assign_profile_to_agent(agent_id: str, profile_id: int, assigned_by: str | None = None) -> bool:
    """Returns True wenn neu zugewiesen, False wenn schon assigned (idempotent)."""
    async with _db() as db:
        try:
            await db.execute(
                "INSERT INTO agent_profiles (agent_id, profile_id, assigned_by) VALUES (?, ?, ?)",
                (agent_id, profile_id, assigned_by),
            )
            await db.commit()
            return True
        except Exception:
            return False


async def unassign_profile_from_agent(agent_id: str, profile_id: int) -> bool:
    async with _db() as db:
        cur = await db.execute(
            "DELETE FROM agent_profiles WHERE agent_id = ? AND profile_id = ?",
            (agent_id, profile_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def get_packages_in_profile(profile_id: int) -> list[dict]:
    """Nur die Paket-Liste eines Profils (ohne Profil-Meta) — fuer Apply-Pfad."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT pp.package_name, pp.version_pin, pp.sort_order "
            "FROM profile_packages "
            "AS pp WHERE pp.profile_id = ? "
            "ORDER BY pp.sort_order, pp.package_name",
            (profile_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_profile_names_for_package(package_name: str) -> list[str]:
    """Welche Profile referenzieren ein bestimmtes Paket — fuer die
    'in Profilen' Spalte in der Pakete-Liste."""
    async with _db() as db:
        async with db.execute(
            "SELECT p.name FROM profile_packages pp "
            "JOIN profiles p ON p.id = pp.profile_id "
            "WHERE pp.package_name = ? "
            "ORDER BY p.name COLLATE NOCASE",
            (package_name,),
        ) as cur:
            return [r[0] for r in await cur.fetchall()]


# ── Event Log (typed business events, nicht HTTP-Audit) ───────────────────────

async def log_audit_event(event_type: str, actor: str | None = None,
                          details: dict | None = None):
    """Schreibt einen typisierten Business-Event ins event_log.

    Verwendet fuer Profile-Aktionen, Bulk-Operationen und andere
    Admin-getriggerte Vorgaenge die nicht im HTTP-Audit-Log auftauchen.
    """
    import json as _json
    detail_json = _json.dumps(details, ensure_ascii=False) if details else None
    async with _db() as db:
        await db.execute(
            "INSERT INTO event_log (event_type, actor, details) VALUES (?, ?, ?)",
            (event_type, actor, detail_json),
        )
        await db.commit()


async def get_event_log(
    limit: int = 200,
    event_type_prefix: str | None = None,
) -> list[dict]:
    """Liefert die letzten N typisierten Events. Optional gefiltert nach
    event_type-Prefix (z.B. 'profile_' fuer alle Profile-Events)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        if event_type_prefix:
            query = (
                "SELECT id, ts, event_type, actor, details FROM event_log "
                "WHERE event_type LIKE ? ORDER BY id DESC LIMIT ?"
            )
            params = (event_type_prefix + "%", limit)
        else:
            query = (
                "SELECT id, ts, event_type, actor, details FROM event_log "
                "ORDER BY id DESC LIMIT ?"
            )
            params = (limit,)
        async with db.execute(query, params) as cur:
            rows = []
            for r in await cur.fetchall():
                row = dict(r)
                # JSON detail-string optional zurueck-parsen
                if row.get("details"):
                    try:
                        import json as _json
                        row["details"] = _json.loads(row["details"])
                    except Exception:
                        pass
                rows.append(row)
            return rows


# ── action_log ──────────────────────────────────────────────

async def create_action_log(
    agent_id: str, hostname: str, package_name: str,
    display_name: str, pkg_type: str, action: str,
    job_id: str | None = None, metadata: str | None = None,
    workflow_run_id: int | None = None,
    triggered_by: str | None = None,
) -> int:
    """INSERT pending action, returns id. Dual-write in install_log."""
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO action_log "
            "(agent_id, hostname, package_name, display_name, pkg_type, action, "
            " job_id, metadata, workflow_run_id, triggered_by) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (agent_id, hostname, package_name, display_name, pkg_type, action,
             job_id, metadata, workflow_run_id, triggered_by),
        )
        log_id = cur.lastrowid
        await db.execute(
            "INSERT INTO install_log (agent_id, hostname, package_name, display_name, action) "
            "VALUES (?,?,?,?,?)",
            (agent_id, hostname, package_name, display_name,
             action if action in ("install", "uninstall") else "install"),
        )
        await db.commit()
        return log_id


async def update_action_log_status(log_id: int, status: str):
    async with _db() as db:
        await db.execute(
            "UPDATE action_log SET status = ? WHERE id = ?", (status, log_id)
        )
        await db.commit()


async def repurpose_queued_action_log(
    log_id: int, job_id: str | None, metadata: str | None = None,
    action: str | None = None,
) -> bool:
    """Existierenden queued/pending action_log fuer einen frischen Dispatch
    nutzen: setzt job_id + metadata, status='pending'. Vom Queue-Tick verwendet
    damit der bestehende Eintrag (mit urspruenglichem created_at) erhalten bleibt.
    `action` uebernimmt die tatsaechlich dispatchte Aktion (winget entscheidet
    erst beim Zustellen zwischen install und upgrade)."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET job_id = ?, metadata = ?, status = 'pending', "
            "action = COALESCE(?, action) "
            "WHERE id = ?",
            (job_id, metadata, action, log_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def complete_action_log(
    log_id: int, status: str, exit_code: int | None = None,
    error_summary: str | None = None, stdout: str | None = None,
):
    async with _db() as db:
        await db.execute(
            "UPDATE action_log SET status = ?, exit_code = ?, error_summary = ?, "
            "stdout = ?, completed_at = datetime('now') WHERE id = ?",
            (status, exit_code, error_summary, stdout, log_id),
        )
        await db.commit()


async def get_open_action_logs_for_run(run_id: int) -> list[dict]:
    """Offene (queued/pending/running) action_log-Eintraege eines Runs."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, status FROM action_log "
            "WHERE workflow_run_id = ? AND status IN ('queued', 'pending', 'running') "
            "AND completed_at IS NULL",
            (run_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def abort_orphan_action_logs_for_run(
    run_id: int, error_summary: str
) -> int:
    """Markiert alle noch offenen action_log Eintraege eines Runs als error.
    Wird vor Resume/Recover aufgerufen, damit Re-Dispatch nicht in eine
    Doppel-pending Lage laeuft. Gibt Anzahl der betroffenen Rows zurueck."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'error', "
            "error_summary = ?, completed_at = datetime('now') "
            "WHERE workflow_run_id = ? AND status IN ('pending', 'running') "
            "AND completed_at IS NULL",
            (error_summary, run_id),
        )
        await db.commit()
        return cur.rowcount or 0


async def timeout_stale_running_actions(max_minutes: int = 60) -> int:
    """Markiert haengende action_log-Eintraege als 'error'. Trifft Eintraege
    mit status IN ('pending','running') OHNE workflow_run_id (Workflow-Runs
    haben ihren eigenen check_timeouts) die aelter als max_minutes sind und
    noch kein completed_at haben. Das ist die Signatur eines haengenden
    Agent-Prozesses, der nie einen Final-Callback schickt — z.B. winget das
    am globalen Windows-Installer-Lock haengt. Gibt Anzahl betroffener Rows
    zurueck."""
    # Gemessen ab dem Claim, nicht ab dem Einreihen: ein Eintrag, der lange
    # in der Warteschlange stand, darf nicht direkt nach dem Start als
    # haengend gelten. Workflow-Zeilen bleiben ausgenommen, solange ihr Run
    # aktiv ist (der hat eigene Timeouts) — ist der Run beendet, sind offene
    # Zeilen verwaist und wuerden den Installer-Slot sonst ewig blockieren.
    # Pausierte Runs haben keine laufende Step-Deadline — ihre offenen Zeilen
    # fallen deshalb unter den Watchdog. Ausnahme: der Neustart-Schritt, der
    # designbedingt stundenlang auf den Post-Reboot-Callback wartet.
    # Eigene Pakete mit laengerem install_/uninstall_timeout bekommen dieses
    # (+15 min fuer Download/Entpacken) statt des globalen Limits.
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'error', "
            "error_summary = ?, completed_at = datetime('now') "
            "WHERE status IN ('pending', 'running') "
            "AND (workflow_run_id IS NULL OR workflow_run_id NOT IN ("
            "     SELECT id FROM workflow_runs "
            "     WHERE status IN ('pending','running'))) "
            "AND NOT (action = 'reboot' AND workflow_run_id IN ("
            "     SELECT id FROM workflow_runs WHERE status = 'paused')) "
            "AND completed_at IS NULL "
            "AND COALESCE(claimed_at, created_at) < datetime('now', '-' || MAX(?, "
            "     COALESCE((SELECT MAX(COALESCE(p.install_timeout, 0), "
            "                          COALESCE(p.uninstall_timeout, 0)) "
            "               FROM packages p "
            "               WHERE p.name = action_log.package_name "
            "                 AND action_log.pkg_type = 'custom'), 0) / 60 + 15"
            ") || ' minutes')",
            (
                f"Timeout: kein Callback innerhalb {int(max_minutes)} min "
                "(Agent-Prozess vermutlich haengen geblieben, z.B. winget am "
                "Installer-Lock).",
                int(max_minutes),
            ),
        )
        await db.commit()
        return cur.rowcount or 0


async def create_queued_action_log(
    agent_id: str, hostname: str, package_name: str,
    display_name: str, pkg_type: str, action: str,
    metadata: str | None = None,
    triggered_by: str | None = None,
) -> int:
    """INSERT action_log mit status='queued'. Wartet auf Agent-Online via Queue-Tick."""
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO action_log "
            "(agent_id, hostname, package_name, display_name, pkg_type, action, "
            " status, metadata, triggered_by, lane, priority, queued_at) "
            "VALUES (?,?,?,?,?,?, 'queued', ?, ?, ?, ?, datetime('now'))",
            (agent_id, hostname, package_name, display_name, pkg_type, action,
             metadata, triggered_by, lane_for(pkg_type, action),
             priority_for(triggered_by)),
        )
        await db.commit()
        return cur.lastrowid


async def list_queued_actions() -> list[dict]:
    """Alle action_log-Eintraege mit status='queued', sortiert nach age (oldest first)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, agent_id, hostname, package_name, display_name, pkg_type, "
            "       action, created_at, metadata "
            "FROM action_log WHERE status = 'queued' "
            "ORDER BY id ASC"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def abort_running_action(log_id: int, note: str, kill_pending: bool = False) -> bool:
    """Laufenden (pending/running) Eintrag von Hand beenden: status 'error',
    completed_at gesetzt, Installer-Slot damit frei. kill_pending=True: der
    Rechner war nicht erreichbar, das Stoppen der Prozesse wird vor dem
    naechsten Auftrag nachgeholt. True wenn ein Eintrag getroffen wurde."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'error', error_summary = ?, "
            "completed_at = datetime('now'), kill_pending = ? "
            "WHERE id = ? AND status IN ('pending', 'running') AND completed_at IS NULL",
            (note, 1 if kill_pending else 0, log_id),
        )
        await db.commit()
        return (cur.rowcount or 0) > 0


async def list_pending_kills(agent_id: str) -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, hostname, job_id, pkg_type, package_name FROM action_log "
            "WHERE agent_id = ? AND kill_pending = 1 ORDER BY id",
            (agent_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def clear_pending_kill(log_id: int, note: str) -> None:
    async with _db() as db:
        await db.execute(
            "UPDATE action_log SET kill_pending = 0, "
            "error_summary = COALESCE(error_summary, '') || ' ' || ? WHERE id = ?",
            (note, log_id),
        )
        await db.commit()


async def cancel_queued_action(log_id: int) -> bool:
    """status=queued → cancelled. Returns True wenn ein Eintrag betroffen."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'cancelled', completed_at = datetime('now') "
            "WHERE id = ? AND status = 'queued'",
            (log_id,),
        )
        await db.commit()
        return cur.rowcount > 0


async def expire_old_queued_actions(max_age_days: int = 7) -> int:
    """Markiert queued action_log-Eintraege aelter als N Tage als 'cancelled'.
    Returns Anzahl der betroffenen Zeilen."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'cancelled', "
            "completed_at = datetime('now'), "
            "error_summary = COALESCE(error_summary, 'queue TTL ueberschritten') "
            "WHERE status = 'queued' "
            "AND created_at < datetime('now', ? || ' days')",
            (f"-{int(max_age_days)}",),
        )
        await db.commit()
        return cur.rowcount


async def cancel_queued_for_missing_agents() -> int:
    """Markiert queued Eintraege als 'cancelled' wenn der Agent nicht mehr
    in der agents-Tabelle existiert (geloescht oder vergessen)."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'cancelled', "
            "completed_at = datetime('now'), "
            "error_summary = COALESCE(error_summary, 'Agent existiert nicht mehr') "
            "WHERE status = 'queued' AND agent_id NOT IN (SELECT agent_id FROM agents)"
        )
        await db.commit()
        return cur.rowcount


async def promote_queued_to_pending(log_id: int) -> bool:
    """status=queued → pending. Wird vom Queue-Tick aufgerufen sobald
    Agent online. Returns True wenn ein Eintrag betroffen."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'pending' "
            "WHERE id = ? AND status = 'queued'",
            (log_id,),
        )
        await db.commit()
        return cur.rowcount > 0


async def requeue_action_log(log_id: int) -> bool:
    """status pending/running → queued. Setzt job_id/completed_at zurueck,
    damit der Queue-Tick den Eintrag erneut zustellt sobald der Agent wieder
    command-reachable ist. Genutzt wenn die Tactical-Zustellung scheitert
    (z.B. 400 direkt nach Reboot, NATS noch nicht reconnected), der Agent
    aber laut Tactical noch existiert. Returns True wenn betroffen."""
    # Auto-Retry-Zeilen entstehen ohne Lane (create_action_log). Ohne Lane
    # holt der Queue-Tick sie nie wieder ab — dann Lane/Prioritaet nachtragen.
    async with _db() as db:
        async with db.execute(
            "SELECT pkg_type, action, lane, priority FROM action_log WHERE id = ?",
            (log_id,),
        ) as c:
            row = await c.fetchone()
        if not row:
            return False
        lane = row[2] or lane_for(row[0], row[1])
        if lane == "none":
            return False
        prio = row[3] if row[3] is not None else PRIO_CONTINUATION
        cur = await db.execute(
            "UPDATE action_log SET status = 'queued', job_id = NULL, "
            "completed_at = NULL, claimed_at = NULL, lane = ?, priority = ?, "
            "queued_at = COALESCE(queued_at, datetime('now')) "
            "WHERE id = ? AND status IN ('pending', 'running')",
            (lane, prio, log_id),
        )
        await db.commit()
        return cur.rowcount > 0


# ── Installations-Warteschlange: atomare Primitive ───────────────────────────

async def enqueue_action(
    agent_id: str, hostname: str, package_name: str, display_name: str,
    pkg_type: str, action: str, *,
    priority: int = PRIO_INTERACTIVE,
    request: dict | None = None,
    triggered_by: str | None = None,
    workflow_run_id: int | None = None,
    metadata: str | None = None,
) -> dict:
    """Reiht eine Operation ein (status='queued').

    Dedup und Insert sind EIN Statement (INSERT ... SELECT ... WHERE NOT
    EXISTS) — zwei gleichzeitige Klicks auf dasselbe Paket koennen sich
    damit nicht beide durchmogeln. Gibt zurueck:
      {"log_id": int, "duplicate": False}                 neu eingereiht
      {"log_id": int, "duplicate": True, "status": str}   war schon offen
    """
    lane = lane_for(pkg_type, action)
    req = json.dumps(request or {}, ensure_ascii=False)
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "INSERT INTO action_log "
            "(agent_id, hostname, package_name, display_name, pkg_type, action, "
            " status, lane, priority, queued_at, request, triggered_by, "
            " workflow_run_id, metadata) "
            "SELECT ?,?,?,?,?,?, 'queued', ?, ?, datetime('now'), ?, ?, ?, ? "
            "WHERE NOT EXISTS ("
            "  SELECT 1 FROM action_log "
            "  WHERE agent_id = ? AND package_name = ? "
            "  AND status IN ('queued','pending','running'))",
            (agent_id, hostname, package_name, display_name, pkg_type, action,
             lane, int(priority), req, triggered_by, workflow_run_id, metadata,
             agent_id, package_name),
        )
        if cur.rowcount:
            log_id = cur.lastrowid
            await db.commit()
            return {"log_id": log_id, "duplicate": False}
        async with db.execute(
            "SELECT id, status, action FROM action_log "
            "WHERE agent_id = ? AND package_name = ? "
            "AND status IN ('queued','pending','running') "
            "ORDER BY id DESC LIMIT 1",
            (agent_id, package_name),
        ) as c2:
            row = await c2.fetchone()
        await db.commit()
        if not row:
            # Der offene Eintrag ist zwischen INSERT und SELECT fertig
            # geworden — selten, Aufrufer soll es einfach nochmal versuchen.
            return {"log_id": None, "duplicate": True, "status": "gone"}
        return {"log_id": row["id"], "duplicate": True,
                "status": row["status"], "action": row["action"]}


async def claim_next(agent_id: str, lane: str) -> dict | None:
    """Beansprucht den naechsten wartenden Eintrag einer Lane (queued → pending).

    Ein einziges UPDATE mit Compare-and-Swap: es greift nur, wenn in der Lane
    gerade nichts in Arbeit ist. Fuer die installer-Lane zaehlen auch offene
    Altzeilen ohne Lane (lane IS NULL), damit die Queue nicht neben einem
    noch alt dispatchten Install startet. Der UNIQUE-Index ist das Netz,
    falls doch zwei Claims kollidieren. Returns die beanspruchte Zeile oder None.
    """
    ph = ",".join("?" * len(INSTALLER_ACTIONS))
    legacy_guard = (
        f" OR (h.lane IS NULL AND h.action IN ({ph}))" if lane == "installer" else ""
    )
    params = [agent_id, lane, agent_id, lane]
    if lane == "installer":
        params.extend(INSTALLER_ACTIONS)
    try:
        async with _db() as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "UPDATE action_log SET status = 'pending', "
                "  claimed_at = datetime('now'), attempts = attempts + 1, "
                "  queue_reason = NULL "
                "WHERE id = ("
                "  SELECT id FROM action_log "
                "  WHERE agent_id = ? AND lane = ? AND status = 'queued' "
                "  ORDER BY priority, id LIMIT 1) "
                "AND status = 'queued' "
                "AND NOT EXISTS ("
                "  SELECT 1 FROM action_log h "
                "  WHERE h.agent_id = ? AND h.status IN ('pending','running') "
                f"  AND (h.lane = ?{legacy_guard})) "
                # Neustart-Sperre: steht ein Workflow-Neustart an, wird nichts
                # Neues mehr begonnen — sonst schiebt jede weitere Installation
                # den Neustart hinaus oder wird von ihm abgerissen. Faellt mit
                # dem Weiterschalten des Runs (step_state = '{}').
                "AND NOT EXISTS ("
                "  SELECT 1 FROM workflow_runs r "
                "  WHERE r.agent_id = ? AND r.status = 'running' "
                "  AND json_extract(r.step_state, '$.reboot_requested') = 1) "
                "RETURNING *",
                params + [agent_id],
            ) as cur:
                # fetchall statt fetchone: bei RETURNING ist das Statement erst
                # nach dem letzten Step abgeschlossen.
                rows = await cur.fetchall()
            row = dict(rows[0]) if rows else None
            if row:
                # Wie create_action_log: Historie in install_log mitschreiben.
                await db.execute(
                    "INSERT INTO install_log "
                    "(agent_id, hostname, package_name, display_name, action) "
                    "VALUES (?,?,?,?,?)",
                    (row["agent_id"], row["hostname"], row["package_name"],
                     row["display_name"],
                     row["action"] if row["action"] in ("install", "uninstall") else "install"),
                )
            await db.commit()
            return row
    except aiosqlite.IntegrityError:
        # Ein paralleler Claim hat den Slot gewonnen — kein Fehler.
        return None


async def release_claim(log_id: int, reason: str) -> bool:
    """pending → queued, wenn die Zustellung scheiterte, bevor der Agent etwas
    gestartet hat. Gibt den Slot frei; der Eintrag behaelt seine Position."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'queued', job_id = NULL, "
            "claimed_at = NULL, queue_reason = ? "
            "WHERE id = ? AND status = 'pending'",
            (reason[:60], log_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def set_queue_reason(log_id: int, reason: str | None) -> None:
    """Warte-Grund eines queued-Eintrags setzen (z.B. agent_offline)."""
    async with _db() as db:
        await db.execute(
            "UPDATE action_log SET queue_reason = ? WHERE id = ? AND status = 'queued'",
            (reason[:60] if reason else None, log_id),
        )
        await db.commit()


async def lane_has_queued(agent_id: str, lane: str) -> bool:
    """Billiger Vorab-Check, damit der Drain keinen Tactical-Pre-Flight fuer
    leere Lanes macht."""
    async with _db() as db:
        async with db.execute(
            "SELECT 1 FROM action_log WHERE agent_id = ? AND lane = ? "
            "AND status = 'queued' LIMIT 1",
            (agent_id, lane),
        ) as cur:
            return (await cur.fetchone()) is not None


async def set_lane_queue_reason(agent_id: str, lane: str, reason: str | None) -> None:
    """Warte-Grund fuer alle wartenden Eintraege einer Lane setzen."""
    async with _db() as db:
        await db.execute(
            "UPDATE action_log SET queue_reason = ? "
            "WHERE agent_id = ? AND lane = ? AND status = 'queued'",
            (reason[:60] if reason else None, agent_id, lane),
        )
        await db.commit()


async def count_running_client_updates() -> int:
    """Tray-Updates in Arbeit, flottenweit (fuer die Drosselung)."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM action_log WHERE pkg_type = 'client_update' "
            "AND status IN ('pending', 'running')"
        ) as cur:
            return (await cur.fetchone())[0]


async def list_agent_history(agent_id: str, limit: int = 40, days: int = 30) -> list[dict]:
    """Letzte Paket-Aktionen eines Agents fuer den Kiosk-Tab 'Verlauf'.
    Workflow-Skripte und Neustarts bleiben draussen (interne Schritte,
    Skript-Ausgaben koennen Interna enthalten)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, package_name, display_name, pkg_type, action, status, "
            "       exit_code, error_summary, stdout, triggered_by, workflow_run_id, "
            "       created_at, completed_at "
            "FROM action_log WHERE agent_id = ? "
            "AND pkg_type != 'script' AND action NOT IN ('run', 'reboot') "
            "AND created_at > datetime('now', ?) "
            "ORDER BY id DESC LIMIT ?",
            (agent_id, f"-{int(days)} days", int(limit)),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def list_agent_queue(agent_id: str) -> list[dict]:
    """Offene Eintraege eines Agents mit Position je Lane — fuer Kiosk- und
    Admin-Anzeige. Laufende zuerst, dann Wartende in Abarbeitungsreihenfolge."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, package_name, display_name, pkg_type, action, status, lane, "
            "       priority, queue_reason, triggered_by, workflow_run_id, attempts, "
            "       COALESCE(queued_at, created_at) AS since, claimed_at "
            "FROM action_log WHERE agent_id = ? "
            "AND status IN ('queued','pending','running') "
            "ORDER BY CASE WHEN status = 'queued' THEN 1 ELSE 0 END, priority, id",
            (agent_id,),
        ) as cur:
            rows = [dict(r) for r in await cur.fetchall()]
    pos: dict[str, int] = {}
    for r in rows:
        if r["status"] == "queued":
            lane = r.get("lane") or "installer"
            pos[lane] = pos.get(lane, 0) + 1
            r["position"] = pos[lane]
        else:
            r["position"] = 0
    return rows


async def open_action_by_package(agent_id: str) -> dict[str, dict]:
    """package_name → offener Eintrag (fuer das op-Feld in /api/v1/packages)."""
    return {r["package_name"]: r for r in await list_agent_queue(agent_id)}


async def prioritize_action(log_id: int) -> bool:
    """Wartenden Eintrag an die Spitze seiner Lane ziehen (Admin 'Vorziehen').
    Prioritaet 1: vor allen Klicks und Bulk-Laeufen, aber hinter Fortsetzungen
    (Retry, Workflow-Folgestep) mit 0."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET priority = 1 WHERE id = ? AND status = 'queued'",
            (log_id,),
        )
        await db.commit()
        return cur.rowcount > 0


async def cancel_own_kiosk_action(agent_id: str, log_id: int) -> bool:
    """Kiosk-Benutzer bricht einen eigenen, noch wartenden Eintrag ab.
    Nur eigener Agent, nur status queued, nur vom Kiosk ausgeloest —
    Admin-/Bulk-/Workflow-Eintraege darf der Benutzer nicht abbrechen."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET status = 'cancelled', completed_at = datetime('now'), "
            "error_summary = 'Vom Benutzer abgebrochen' "
            "WHERE id = ? AND agent_id = ? AND status = 'queued' "
            "AND triggered_by LIKE 'kiosk%' AND workflow_run_id IS NULL",
            (log_id, agent_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def installer_lane_holder(agent_id: str) -> dict | None:
    """Der Eintrag, der gerade den Installer-Slot eines Agents belegt (inkl.
    offener Altzeilen ohne Lane) — oder None. Vor einem Neustart pruefen,
    damit keine laufende Installation abgerissen wird."""
    ph = ",".join("?" * len(INSTALLER_ACTIONS))
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, package_name, display_name, action, claimed_at, created_at "
            "FROM action_log WHERE agent_id = ? AND status IN ('pending','running') "
            f"AND (lane = 'installer' OR (lane IS NULL AND action IN ({ph}))) "
            "ORDER BY id LIMIT 1",
            (agent_id, *INSTALLER_ACTIONS),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_runs_with_reboot_request() -> list[dict]:
    """Laufende Runs mit angefordertem, aber noch nicht ausgeloestem Neustart."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM workflow_runs WHERE status = 'running' "
            "AND json_extract(step_state, '$.reboot_requested') = 1 "
            "AND COALESCE(json_extract(step_state, '$.reboot_triggered'), 0) = 0"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def adopt_for_workflow(log_id: int, run_id: int, priority: int) -> bool:
    """Haengt einen offenen Nicht-Workflow-Eintrag an einen Workflow-Run.
    Dessen Final-Callback advanced dann den Run — sonst wartete der
    Install-Step auf einen Callback, der den Run nie erreicht. Wartet der
    Eintrag noch, bekommt er die (hoehere) Workflow-Prioritaet."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET workflow_run_id = ?, "
            "priority = MIN(priority, ?) "
            "WHERE id = ? AND workflow_run_id IS NULL "
            "AND status IN ('queued','pending','running')",
            (run_id, int(priority), log_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def count_open_actions(agent_id: str) -> int:
    """Offene (wartende oder laufende) Eintraege eines Agents — Schutz gegen
    eine vom Kiosk aus beliebig gefuellte Warteschlange."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM action_log WHERE agent_id = ? "
            "AND status IN ('queued','pending','running')",
            (agent_id,),
        ) as cur:
            return (await cur.fetchone())[0]


async def count_queued_with_reason(reason: str) -> int:
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM action_log WHERE status = 'queued' AND queue_reason = ?",
            (reason,),
        ) as cur:
            return (await cur.fetchone())[0]


async def agents_with_queued() -> list[str]:
    """Agents mit mindestens einem wartenden Eintrag, aeltester zuerst."""
    async with _db() as db:
        async with db.execute(
            "SELECT agent_id, MIN(COALESCE(queued_at, created_at)) AS oldest "
            "FROM action_log WHERE status = 'queued' "
            "AND lane IN ('installer','light','client') "
            "GROUP BY agent_id ORDER BY oldest"
        ) as cur:
            return [r[0] for r in await cur.fetchall()]


async def queue_position(log_id: int) -> dict | None:
    """Position eines wartenden Eintrags in seiner Lane.
    position 1 = als Naechstes. busy = Lane gerade belegt."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, agent_id, lane, priority, status FROM action_log WHERE id = ?",
            (log_id,),
        ) as cur:
            me = await cur.fetchone()
        if not me:
            return None
        if me["status"] != "queued":
            return {"position": 0, "status": me["status"], "busy": True}
        async with db.execute(
            "SELECT COUNT(*) FROM action_log "
            "WHERE agent_id = ? AND lane = ? AND status = 'queued' "
            "AND (priority < ? OR (priority = ? AND id < ?))",
            (me["agent_id"], me["lane"], me["priority"], me["priority"], me["id"]),
        ) as cur:
            ahead = (await cur.fetchone())[0]
        async with db.execute(
            "SELECT package_name, display_name FROM action_log "
            "WHERE agent_id = ? AND lane = ? AND status IN ('pending','running') "
            "ORDER BY id LIMIT 1",
            (me["agent_id"], me["lane"]),
        ) as cur:
            holder = await cur.fetchone()
        return {
            "position": ahead + 1,
            "status": "queued",
            "busy": holder is not None,
            "current": (holder["display_name"] or holder["package_name"]) if holder else None,
        }


async def get_action_log(
    agent_id: str | None = None, package_name: str | None = None,
    status: str | None = None, pkg_type: str | None = None,
    q: str | None = None,
    limit: int = 50, offset: int = 0,
    sort: str = "created",
) -> list[dict]:
    """Filterbarer Query OHNE stdout (nur in Detail-Endpoint).

    sort: 'created' = neueste Aktion zuerst (id), 'activity' = zuletzt
    veraenderte zuerst (abgeschlossen, sonst gestartet, sonst erstellt).
    """
    clauses: list[str] = []
    params: list = []
    if agent_id:
        clauses.append("al.agent_id = ?"); params.append(agent_id)
    if package_name:
        clauses.append("al.package_name = ?"); params.append(package_name)
    if status:
        clauses.append("al.status = ?"); params.append(status)
    if pkg_type:
        clauses.append("al.pkg_type = ?"); params.append(pkg_type)
    if q:
        like = f"%{q.strip()}%"
        clauses.append("(al.hostname LIKE ? OR a.logged_in_user LIKE ? OR al.display_name LIKE ?)")
        params.extend([like, like, like])
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    order = "last_activity_at DESC, al.id DESC" if sort == "activity" else "al.id DESC"
    params += [limit, offset]
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT al.id, al.agent_id, al.hostname, al.package_name, al.display_name, "
            f"al.pkg_type, al.action, al.status, al.exit_code, al.error_summary, "
            f"al.created_at, al.claimed_at, al.completed_at, al.error_acked_at, al.triggered_by, "
            f"al.workflow_run_id, a.logged_in_user, "
            f"COALESCE(al.completed_at, al.claimed_at, al.created_at) AS last_activity_at "
            f"FROM action_log al LEFT JOIN agents a ON a.agent_id = al.agent_id "
            f"{where} "
            f"ORDER BY {order} LIMIT ? OFFSET ?",
            params,
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_action_log_detail(log_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM action_log WHERE id = ?", (log_id,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def update_action_log_output(log_id: int, stdout: str):
    """Inkrementelles stdout-Update ohne Statusaenderung (fuer Progress-Callbacks)."""
    async with _db() as db:
        await db.execute(
            "UPDATE action_log SET stdout = ? WHERE id = ? AND status IN ('pending', 'running')",
            (stdout, log_id),
        )
        await db.commit()


async def get_action_log_by_job_id(job_id: str) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM action_log WHERE job_id = ?", (job_id,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_agent_error_counts(since_hours: int = 24) -> dict:
    """Returns {agent_id: error_count} fuer Agents mit OFFENEN (un-acked) Fehlern."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, COUNT(*) as cnt FROM action_log "
            "WHERE status = 'error' AND created_at > datetime('now', ? || ' hours') "
            "AND error_acked_at IS NULL "
            "GROUP BY agent_id",
            (f"-{since_hours}",),
        ) as cur:
            return {r["agent_id"]: r["cnt"] for r in await cur.fetchall()}


async def get_package_failed_counts() -> dict:
    """Returns {package_name: count} — Agents wo letzte Aktion error war."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT package_name, COUNT(DISTINCT agent_id) as cnt FROM action_log "
            "WHERE status = 'error' "
            "AND id IN ("
            "  SELECT MAX(id) FROM action_log "
            "  GROUP BY agent_id, package_name"
            ") GROUP BY package_name",
        ) as cur:
            return {r["package_name"]: r["cnt"] for r in await cur.fetchall()}


async def cleanup_action_logs(days: int = 30) -> int:
    async with _db() as db:
        cur = await db.execute(
            "DELETE FROM action_log WHERE created_at < datetime('now', ? || ' days')",
            (f"-{days}",),
        )
        await db.commit()
        return cur.rowcount


# ── Action-Log Error Acknowledge / Delete (v2.3.0) ────────────────────────────


async def get_action_log_errors(
    show: str = "open", limit: int = 500
) -> list[dict]:
    """Liefert action_log-Eintraege mit status='error', joined mit Hostname.
    show='open' (default, unacked) | 'acked' | 'all'."""
    where_extra = ""
    if show == "open":
        where_extra = " AND (al.error_acked_at IS NULL OR al.error_acked_at = '')"
    elif show == "acked":
        where_extra = " AND al.error_acked_at IS NOT NULL AND al.error_acked_at != ''"
    # 'all' => kein Extra-Filter
    limit = max(1, min(int(limit), 1000))
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT al.id, al.agent_id, al.hostname, al.package_name, "
            "al.display_name, al.pkg_type, al.action, al.status, "
            "al.exit_code, al.error_summary, al.created_at, "
            "al.completed_at, al.error_acked_at, al.job_id "
            "FROM action_log al "
            f"WHERE al.status = 'error'{where_extra} "
            "ORDER BY al.id DESC LIMIT ?",
            (limit,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_latest_action_per_agent(package_name: str) -> dict[str, dict]:
    """Map agent_id → letzter action_log-Eintrag fuer dieses Paket.
    Genutzt im Phased-Rollout-Detail um pro Agent zu zeigen ob/wie
    der Rollout dort angekommen ist (pending/running/success/error)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.id, a.action, a.status, a.exit_code, "
            "       a.error_summary, a.created_at, a.completed_at "
            "FROM action_log a "
            "INNER JOIN ("
            "  SELECT agent_id, MAX(id) AS max_id FROM action_log "
            "  WHERE package_name = ? GROUP BY agent_id"
            ") b ON a.id = b.max_id",
            (package_name,),
        ) as cur:
            return {r["agent_id"]: dict(r) for r in await cur.fetchall()}


async def get_action_log_error_counts() -> dict:
    """Returns {open: N, acked: N, total: N} fuer die Errors-Tab Header-Anzeige."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT "
            "  SUM(CASE WHEN error_acked_at IS NULL OR error_acked_at = '' THEN 1 ELSE 0 END) AS open_n, "
            "  SUM(CASE WHEN error_acked_at IS NOT NULL AND error_acked_at != '' THEN 1 ELSE 0 END) AS acked_n, "
            "  COUNT(*) AS total_n "
            "FROM action_log WHERE status = 'error'"
        ) as cur:
            row = await cur.fetchone()
    if not row:
        return {"open": 0, "acked": 0, "total": 0}
    return {
        "open":  int(row["open_n"] or 0),
        "acked": int(row["acked_n"] or 0),
        "total": int(row["total_n"] or 0),
    }


async def ack_action_log_error(log_id: int) -> bool:
    """Markiert einen action_log-Fehler als bestaetigt. Idempotent.
    Returns True wenn Zeile existiert, sonst False."""
    async with _db() as db:
        cur = await db.execute(
            "UPDATE action_log SET error_acked_at = datetime('now') "
            "WHERE id = ? AND status = 'error'",
            (int(log_id),),
        )
        await db.commit()
        return cur.rowcount > 0


async def delete_action_log_row(log_id: int) -> bool:
    """Loescht einen einzelnen action_log-Eintrag. Returns True bei Erfolg."""
    async with _db() as db:
        cur = await db.execute(
            "DELETE FROM action_log WHERE id = ?", (int(log_id),)
        )
        await db.commit()
        return cur.rowcount > 0


async def bulk_ack_action_log(ids: list[int]) -> int:
    """Bestaetigt mehrere action_log-Fehler in einem Rutsch.
    Akzeptiert nur Eintraege mit status='error'. Returns Anzahl modifizierter Zeilen."""
    if not ids:
        return 0
    # Cap auf 200 — siehe admin endpoint
    ids = [int(i) for i in ids][:200]
    placeholders = ",".join("?" * len(ids))
    async with _db() as db:
        cur = await db.execute(
            f"UPDATE action_log SET error_acked_at = datetime('now') "
            f"WHERE id IN ({placeholders}) AND status = 'error' "
            f"AND (error_acked_at IS NULL OR error_acked_at = '')",
            ids,
        )
        await db.commit()
        return cur.rowcount or 0


async def bulk_delete_action_log(ids: list[int]) -> int:
    """Loescht mehrere action_log-Eintraege. Returns Anzahl geloeschter Zeilen."""
    if not ids:
        return 0
    ids = [int(i) for i in ids][:200]
    placeholders = ",".join("?" * len(ids))
    async with _db() as db:
        cur = await db.execute(
            f"DELETE FROM action_log WHERE id IN ({placeholders})",
            ids,
        )
        await db.commit()
        return cur.rowcount or 0


# ── Workflows ─────────────────────────────────────────────────────────────────


async def get_workflows() -> list[dict]:
    """Alle Workflows, alphabetisch sortiert."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, name, description, steps, kiosk_enabled, kiosk_description, "
            "       created_at, updated_at "
            "FROM workflows ORDER BY name COLLATE NOCASE"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_workflow(workflow_id: int) -> dict | None:
    """Einzelner Workflow per ID."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, name, description, steps, kiosk_enabled, kiosk_description, "
            "       created_at, updated_at "
            "FROM workflows WHERE id = ?",
            (workflow_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def create_workflow(
    name: str, description: str, steps: str,
    kiosk_enabled: int = 0, kiosk_description: str = "",
) -> int:
    """Neuen Workflow anlegen. `steps` ist ein JSON-String (Liste von Step-Objekten).
    Wirft IntegrityError bei doppeltem Name. Gibt die neue ID zurueck."""
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO workflows "
            "(name, description, steps, kiosk_enabled, kiosk_description) "
            "VALUES (?, ?, ?, ?, ?)",
            (name, description or "", steps or "[]",
             1 if kiosk_enabled else 0, kiosk_description or ""),
        )
        await db.commit()
        return cur.lastrowid


async def update_workflow(
    workflow_id: int, name: str, description: str, steps: str,
    kiosk_enabled: int = 0, kiosk_description: str = "",
):
    """Workflow-Metadaten + Steps aktualisieren. updated_at wird gesetzt."""
    async with _db() as db:
        await db.execute(
            "UPDATE workflows "
            "SET name = ?, description = ?, steps = ?, "
            "    kiosk_enabled = ?, kiosk_description = ?, "
            "    updated_at = datetime('now') "
            "WHERE id = ?",
            (name, description or "", steps or "[]",
             1 if kiosk_enabled else 0, kiosk_description or "",
             workflow_id),
        )
        await db.commit()


async def list_kiosk_workflows_for_agent(agent_id: str) -> list[dict]:
    """Kiosk-freigegebene Workflows (global, ohne agent_workflows-Filter).
    `agent_id` bleibt im Signature fuer kuenftige per-Agent-Filterung."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, name, description, steps, kiosk_description "
            "FROM workflows WHERE kiosk_enabled = 1 "
            "ORDER BY name COLLATE NOCASE"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def is_workflow_kiosk_visible_for_agent(agent_id: str, workflow_id: int) -> bool:
    """Prueft ob ein Workflow im Kiosk verfuegbar ist (global, nur kiosk_enabled)."""
    async with _db() as db:
        async with db.execute(
            "SELECT 1 FROM workflows WHERE id = ? AND kiosk_enabled = 1",
            (workflow_id,),
        ) as cur:
            return (await cur.fetchone()) is not None


async def delete_workflow(workflow_id: int):
    """Loescht einen Workflow inkl. agent_workflows und abgeschlossener Runs.
    Wirft ValueError wenn noch aktive (pending/running) Runs vorhanden sind."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM workflow_runs "
            "WHERE workflow_id = ? AND status IN ('pending', 'running')",
            (workflow_id,),
        ) as cur:
            active = (await cur.fetchone())[0]
        if active:
            raise ValueError(
                f"Workflow hat noch {active} aktive Run(s) — erst abbrechen."
            )
        # workflow_runs FK auf workflows — explizit loeschen (kein ON DELETE CASCADE
        # in der DDL, SQLite erlaubt kein nachtraegliches ALTER FOREIGN KEY).
        # action_log.workflow_run_id wird auf NULL gesetzt damit die Logs erhalten bleiben.
        await db.execute(
            "UPDATE action_log SET workflow_run_id = NULL "
            "WHERE workflow_run_id IN ("
            "  SELECT id FROM workflow_runs WHERE workflow_id = ?"
            ")",
            (workflow_id,),
        )
        await db.execute(
            "DELETE FROM workflow_runs WHERE workflow_id = ?", (workflow_id,)
        )
        await db.execute(
            "DELETE FROM agent_workflows WHERE workflow_id = ?", (workflow_id,)
        )
        await db.execute("DELETE FROM workflows WHERE id = ?", (workflow_id,))
        await db.commit()


# ── Workflow Assignments ──────────────────────────────────────────────────────


async def assign_workflow_to_agent(
    agent_id: str, workflow_id: int, assigned_by: str | None = None
) -> bool:
    """Weist einem Agent einen Workflow zu (idempotent).
    Gibt True zurueck wenn neu angelegt, False wenn schon vorhanden."""
    async with _db() as db:
        try:
            await db.execute(
                "INSERT INTO agent_workflows (agent_id, workflow_id, assigned_by) "
                "VALUES (?, ?, ?)",
                (agent_id, workflow_id, assigned_by),
            )
            await db.commit()
            return True
        except Exception:
            return False


async def unassign_workflow_from_agent(agent_id: str, workflow_id: int) -> bool:
    """Entfernt Workflow-Zuweisung fuer einen Agent. True wenn vorhanden war."""
    async with _db() as db:
        cur = await db.execute(
            "DELETE FROM agent_workflows WHERE agent_id = ? AND workflow_id = ?",
            (agent_id, workflow_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def list_agent_workflows(agent_id: str) -> list[dict]:
    """Alle Workflows die einem Agent zugewiesen sind (mit Workflow-Meta)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT w.id, w.name, w.description, w.steps, "
            "       aw.assigned_at, aw.assigned_by "
            "FROM agent_workflows aw "
            "JOIN workflows w ON w.id = aw.workflow_id "
            "WHERE aw.agent_id = ? "
            "ORDER BY w.name COLLATE NOCASE",
            (agent_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_agents_for_workflow(workflow_id: int) -> list[dict]:
    """Alle Agents denen ein bestimmter Workflow zugewiesen ist."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.last_seen, aw.assigned_at "
            "FROM agent_workflows aw "
            "JOIN agents a ON a.agent_id = aw.agent_id "
            "WHERE aw.workflow_id = ? "
            "ORDER BY a.hostname",
            (workflow_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


# ── Workflow Runs ──────────────────────────────────────────────────────────────


async def create_workflow_run(
    workflow_id: int, agent_id: str, hostname: str, step_snapshot: str,
    created_by: str | None = None,
) -> int:
    """Neuen Workflow-Run anlegen. Status=running, started_at=now.
    `step_snapshot` ist ein JSON-String (Kopie der Steps zum Zeitpunkt des Starts).
    `created_by`: NULL = system, 'admin:<user>' = Admin-UI, 'kiosk:<user>' = Tray.
    Gibt die neue Run-ID zurueck."""
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO workflow_runs "
            "(workflow_id, agent_id, hostname, step_snapshot, "
            " current_step, status, started_at, created_by) "
            "VALUES (?, ?, ?, ?, 0, 'running', datetime('now'), ?)",
            (workflow_id, agent_id, hostname, step_snapshot, created_by),
        )
        await db.commit()
        return cur.lastrowid


async def get_workflow_run(run_id: int) -> dict | None:
    """Einzelner Workflow-Run per ID."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, workflow_id, agent_id, hostname, step_snapshot, "
            "       current_step, status, step_state, step_deadline_at, "
            "       started_at, created_by, updated_at "
            "FROM workflow_runs WHERE id = ?",
            (run_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_active_run_for_agent(agent_id: str) -> dict | None:
    """Aktiver (pending oder running) Workflow-Run fuer einen Agent.
    Pro Agent darf es laut UNIQUE-Index nur einen geben."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, workflow_id, agent_id, hostname, step_snapshot, "
            "       current_step, status, step_state, step_deadline_at, "
            "       started_at, created_by, updated_at "
            "FROM workflow_runs "
            "WHERE agent_id = ? AND status IN ('pending', 'running', 'paused')",
            (agent_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def cas_workflow_step_state(
    run_id: int, expected: str | None, new_state: str,
) -> bool:
    """Compare-and-swap auf workflow_runs.step_state.

    True wenn geschrieben, False wenn der State sich zwischenzeitlich
    geaendert hat (z.B. paralleler Error-Callback hat den Retry schon
    gezogen). Verhindert doppeltes retry_count-Inkrement + Doppel-Dispatch.
    """
    async with _db() as db:
        if expected is None:
            cur = await db.execute(
                "UPDATE workflow_runs SET step_state = ?, "
                "updated_at = datetime('now') "
                "WHERE id = ? AND step_state IS NULL AND status = 'running'",
                (new_state, run_id),
            )
        else:
            cur = await db.execute(
                "UPDATE workflow_runs SET step_state = ?, "
                "updated_at = datetime('now') "
                "WHERE id = ? AND step_state = ? AND status = 'running'",
                (new_state, run_id, expected),
            )
        await db.commit()
        return cur.rowcount > 0


async def update_workflow_run(run_id: int, **kwargs):
    """Flexibles Update fuer workflow_runs. updated_at wird immer gesetzt.

    Unterstuetzte kwargs: status, current_step, step_state, step_deadline_at,
    started_at. Der spezielle Sentinel-String 'SQL:datetime(now)' wird als
    nackter SQL-Ausdruck eingefuegt statt als gebundener Parameter."""
    if not kwargs:
        return
    _ALLOWED = {"status", "current_step", "step_state", "step_deadline_at", "started_at"}
    for key in kwargs:
        if key not in _ALLOWED:
            raise ValueError(f"update_workflow_run: unerlaubter Key {key!r}")
    fields: list[str] = []
    params: list = []
    # Spezielle SQL-Ausdruecke die nicht als Parameter gebunden werden sollen
    _SQL_EXPRS = {"datetime('now')"}
    for key, val in kwargs.items():
        if isinstance(val, str) and val in _SQL_EXPRS:
            fields.append(f"{key} = {val}")
        else:
            fields.append(f"{key} = ?")
            params.append(val)
    fields.append("updated_at = datetime('now')")
    params.append(run_id)
    async with _db() as db:
        await db.execute(
            f"UPDATE workflow_runs SET {', '.join(fields)} WHERE id = ?",
            params,
        )
        await db.commit()


async def get_workflow_runs_for_agent(
    agent_id: str, limit: int = 20
) -> list[dict]:
    """Letzte Workflow-Runs eines Agents, neueste zuerst, mit Workflow-Name."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT r.id, r.workflow_id, r.agent_id, r.hostname, "
            "       r.current_step, r.status, r.step_state, r.step_snapshot, "
            "       r.step_deadline_at, r.started_at, r.created_by, r.updated_at, "
            "       w.name AS workflow_name "
            "FROM workflow_runs r "
            "JOIN workflows w ON w.id = r.workflow_id "
            "WHERE r.agent_id = ? "
            "ORDER BY r.id DESC LIMIT ?",
            (agent_id, limit),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_overdue_workflow_runs() -> list[dict]:
    """Laufende Runs deren step_deadline_at in der Vergangenheit liegt.
    Wird vom Scheduler-Job fuer Timeout-Handling aufgerufen."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, workflow_id, agent_id, hostname, "
            "       current_step, status, step_state, step_deadline_at, "
            "       started_at, updated_at "
            "FROM workflow_runs "
            "WHERE status = 'running' "
            "  AND step_deadline_at IS NOT NULL "
            "  AND step_deadline_at < datetime('now')"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_running_workflow_runs() -> list[dict]:
    """Alle aktuell laufenden Workflow-Runs (status=running)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT r.id, r.workflow_id, r.agent_id, r.hostname, "
            "       r.current_step, r.status, r.step_state, "
            "       r.step_deadline_at, r.started_at, r.updated_at, "
            "       w.name AS workflow_name "
            "FROM workflow_runs r "
            "JOIN workflows w ON w.id = r.workflow_id "
            "WHERE r.status = 'running' "
            "ORDER BY r.started_at"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_pending_actions_for_agent(agent_id: str) -> list[dict]:
    """Liefert Reboot-Pending-Aktionen fuer einen Agent — aus dem aktuell
    laufenden Workflow-Run.

    Gibt eine Liste von Action-Dicts zurueck. Jedes Dict hat mindestens:
      {type, message, countdown, can_defer}

    Aktuell werden nur Schritte vom Typ 'reboot' ausgewertet, bei denen
    der Run auf diesen Schritt wartet (current_step zeigt auf einen
    reboot-Step der noch nicht abgeschlossen ist)."""
    run = await get_active_run_for_agent(agent_id)
    if not run or run["status"] != "running":
        return []

    try:
        steps = json.loads(run["step_snapshot"] or "[]")
    except Exception:
        return []

    step_idx = run.get("current_step", 0)
    if step_idx < 0 or step_idx >= len(steps):
        return []

    current = steps[step_idx]
    if current.get("type") != "reboot":
        return []

    try:
        state = json.loads(run.get("step_state") or "{}")
    except Exception:
        state = {}

    # Nicht anzeigen wenn Reboot schon getriggert oder angefordert wurde
    # (angefordert = wartet auf Ende der laufenden Installation)
    if state.get("reboot_triggered") or state.get("reboot_requested"):
        return []

    # Nicht anzeigen wenn noch im Verschieben-Zeitfenster
    deferred_until = state.get("deferred_until")
    if deferred_until:
        from datetime import datetime, timezone
        try:
            dt = datetime.fromisoformat(deferred_until.replace(" ", "T"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt > datetime.now(timezone.utc):
                return []
        except Exception:
            pass

    payload = current.get("payload", {})
    max_deferrals = int(payload.get("max_deferrals", 3))
    deferrals = int(state.get("deferrals", 0))

    # Countdown als feste Deadline (beim ersten Ausliefern gesetzt): wird der
    # Dialog per X geschlossen und beim naechsten Poll neu gezeigt, laeuft die
    # Restzeit weiter statt wieder bei vollem Countdown zu beginnen. Nach
    # einem Verschieben wird die Deadline geloescht und neu gesetzt.
    from datetime import datetime as _dt, timedelta as _td, timezone as _tz
    countdown_total = int(payload.get("countdown", 300))
    now = _dt.now(_tz.utc)
    deadline = None
    raw_dl = state.get("countdown_deadline")
    if raw_dl:
        try:
            deadline = _dt.fromisoformat(str(raw_dl))
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=_tz.utc)
        except Exception:
            deadline = None
    if deadline is None:
        deadline = now + _td(seconds=countdown_total)
        new_state = dict(state)
        new_state["countdown_deadline"] = deadline.isoformat()
        # CAS: ein paralleles defer/reboot-now darf nicht ueberschrieben werden
        await cas_workflow_step_state(
            run["id"], run.get("step_state"), json.dumps(new_state),
        )
    remaining = int((deadline - now).total_seconds())

    action = {
        "type": "reboot",
        "message": payload.get("message", "Ein Neustart ist erforderlich."),
        "countdown": max(10, min(countdown_total, remaining)),
        "can_defer": deferrals < max_deferrals,
        "run_id": run["id"],
        "step": step_idx,
    }
    return [action]


# ── Mitteilungen (v2.10) ──────────────────────────────────────────────────────

_TARGET_GROUP_COLS = "id, name, kind, agent_ids, rules, created_by, created_at, updated_at"
_MESSAGE_COLS = (
    "id, header, title, body, severity, link_url, link_label, target_group_id, "
    "schedule, show_hours, valid_from, valid_until, status, created_by, "
    "created_at, updated_at"
)


async def list_target_groups() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_TARGET_GROUP_COLS} FROM target_groups ORDER BY name"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_target_group(group_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_TARGET_GROUP_COLS} FROM target_groups WHERE id = ?", (group_id,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def create_target_group(name: str, kind: str, agent_ids: str, rules: str,
                              created_by: str | None) -> int:
    async with _db() as db:
        cur = await db.execute(
            "INSERT INTO target_groups (name, kind, agent_ids, rules, created_by) "
            "VALUES (?, ?, ?, ?, ?)",
            (name, kind, agent_ids, rules, created_by),
        )
        await db.commit()
        return cur.lastrowid


async def update_target_group(group_id: int, name: str, kind: str,
                              agent_ids: str, rules: str):
    async with _db() as db:
        await db.execute(
            "UPDATE target_groups SET name = ?, kind = ?, agent_ids = ?, rules = ?, "
            "updated_at = datetime('now') WHERE id = ?",
            (name, kind, agent_ids, rules, group_id),
        )
        await db.commit()


async def delete_target_group(group_id: int):
    """Zurueckgezogene Mitteilungen verlieren den Bezug (FK), aktive/pausierte
    blockieren das Loeschen schon im Endpoint."""
    async with _db() as db:
        await db.execute(
            "UPDATE messages SET target_group_id = NULL "
            "WHERE target_group_id = ? AND status = 'cancelled'",
            (group_id,),
        )
        await db.execute("DELETE FROM target_groups WHERE id = ?", (group_id,))
        await db.commit()


async def count_messages_for_group(group_id: int) -> int:
    """Nicht zurueckgezogene Mitteilungen, die diese Gruppe nutzen."""
    async with _db() as db:
        async with db.execute(
            "SELECT COUNT(*) FROM messages WHERE target_group_id = ? "
            "AND status != 'cancelled'",
            (group_id,),
        ) as cur:
            return (await cur.fetchone())[0]


async def list_messages() -> list[dict]:
    """Mitteilungen mit Ausgaben- und Quittungszaehlern (ueber alle Ausgaben)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {', '.join('m.' + c.strip() for c in _MESSAGE_COLS.split(','))}, "
            "g.name AS target_group_name, "
            "(SELECT COUNT(*) FROM message_occurrences o WHERE o.message_id = m.id) "
            "  AS occurrence_count, "
            "(SELECT MAX(o.fire_at) FROM message_occurrences o WHERE o.message_id = m.id) "
            "  AS last_fire_at, "
            "(SELECT COUNT(*) FROM message_receipts r JOIN message_occurrences o "
            "   ON o.id = r.occurrence_id WHERE o.message_id = m.id) AS delivered, "
            "(SELECT COUNT(*) FROM message_receipts r JOIN message_occurrences o "
            "   ON o.id = r.occurrence_id WHERE o.message_id = m.id "
            "   AND r.shown_at IS NOT NULL) AS shown, "
            "(SELECT COUNT(*) FROM message_receipts r JOIN message_occurrences o "
            "   ON o.id = r.occurrence_id WHERE o.message_id = m.id "
            "   AND r.acked_at IS NOT NULL) AS acked "
            "FROM messages m LEFT JOIN target_groups g ON g.id = m.target_group_id "
            "ORDER BY m.id DESC"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_message(message_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_MESSAGE_COLS} FROM messages WHERE id = ?", (message_id,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def create_message(**fields) -> int:
    cols = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    async with _db() as db:
        cur = await db.execute(
            f"INSERT INTO messages ({cols}) VALUES ({marks})", tuple(fields.values())
        )
        await db.commit()
        return cur.lastrowid


_MESSAGE_UPDATABLE = {
    "header", "title", "body", "severity", "link_url", "link_label",
    "target_group_id", "schedule", "show_hours", "valid_from", "valid_until", "status",
}


async def update_message(message_id: int, **fields):
    fields = {k: v for k, v in fields.items() if k in _MESSAGE_UPDATABLE}
    if not fields:
        return
    sets = ", ".join(f"{k} = ?" for k in fields)
    async with _db() as db:
        await db.execute(
            f"UPDATE messages SET {sets}, updated_at = datetime('now') WHERE id = ?",
            (*fields.values(), message_id),
        )
        await db.commit()


async def list_active_messages() -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT {_MESSAGE_COLS} FROM messages WHERE status = 'active'"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_last_occurrence(message_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, message_id, fire_at, expires_at FROM message_occurrences "
            "WHERE message_id = ? ORDER BY fire_at DESC LIMIT 1",
            (message_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def create_occurrence(message_id: int, fire_at: str, expires_at: str,
                            target_ids: str | None = None) -> int | None:
    """Idempotent ueber UNIQUE(message_id, fire_at). None = gab es schon.
    target_ids: JSON-Snapshot der Zielgeraete zum Ausgabezeitpunkt."""
    async with _db() as db:
        cur = await db.execute(
            "INSERT OR IGNORE INTO message_occurrences (message_id, fire_at, expires_at, target_ids) "
            "VALUES (?, ?, ?, ?)",
            (message_id, fire_at, expires_at, target_ids),
        )
        await db.commit()
        return cur.lastrowid if cur.rowcount else None


async def expire_open_occurrences(message_id: int):
    """Laufende Ausgaben sofort beenden (Mitteilung pausiert/zurueckgezogen)."""
    async with _db() as db:
        await db.execute(
            "UPDATE message_occurrences SET expires_at = datetime('now') "
            "WHERE message_id = ? AND expires_at > datetime('now')",
            (message_id,),
        )
        await db.commit()


async def list_occurrences(message_id: int, limit: int = 20) -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT o.id, o.fire_at, o.expires_at, o.target_ids, "
            "(SELECT COUNT(*) FROM message_receipts r WHERE r.occurrence_id = o.id) AS delivered, "
            "(SELECT COUNT(*) FROM message_receipts r WHERE r.occurrence_id = o.id "
            "   AND r.shown_at IS NOT NULL) AS shown, "
            "(SELECT COUNT(*) FROM message_receipts r WHERE r.occurrence_id = o.id "
            "   AND r.acked_at IS NOT NULL) AS acked "
            "FROM message_occurrences o WHERE o.message_id = ? "
            "ORDER BY o.fire_at DESC LIMIT ?",
            (message_id, limit),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def list_receipts(occurrence_id: int) -> list[dict]:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT r.agent_id, COALESCE(a.hostname, r.agent_id) AS hostname, "
            "r.win_user, r.delivered_at, r.shown_at, r.acked_at "
            "FROM message_receipts r LEFT JOIN agents a ON a.agent_id = r.agent_id "
            "WHERE r.occurrence_id = ? ORDER BY hostname, r.win_user",
            (occurrence_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def list_message_receipts(message_id: int) -> list[dict]:
    """Alle Quittungen ueber alle Ausgaben einer Mitteilung (Export, Zaehlung)."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT r.occurrence_id, r.agent_id, r.win_user, r.delivered_at, r.shown_at, r.acked_at "
            "FROM message_receipts r JOIN message_occurrences o ON o.id = r.occurrence_id "
            "WHERE o.message_id = ?",
            (message_id,),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_live_occurrences() -> list[dict]:
    """Ausgaben im Anzeigefenster, deren Mitteilung aktiv ist — inkl. Inhalt."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT o.id AS occurrence_id, o.fire_at, o.expires_at, m.id AS message_id, "
            "m.header, m.title, m.body, m.severity, m.link_url, m.link_label, "
            "m.target_group_id "
            "FROM message_occurrences o JOIN messages m ON m.id = o.message_id "
            "WHERE m.status = 'active' AND o.fire_at <= datetime('now') "
            "AND o.expires_at > datetime('now') ORDER BY o.fire_at"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_occurrence(occurrence_id: int) -> dict | None:
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT o.id AS occurrence_id, o.message_id, o.fire_at, o.expires_at, o.target_ids, "
            "m.target_group_id, m.severity, m.status "
            "FROM message_occurrences o JOIN messages m ON m.id = o.message_id "
            "WHERE o.id = ?",
            (occurrence_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None


async def get_receipts_for_user(agent_id: str, win_user: str,
                                occurrence_ids: list[int]) -> dict[int, dict]:
    if not occurrence_ids:
        return {}
    marks = ",".join("?" for _ in occurrence_ids)
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            f"SELECT occurrence_id, delivered_at, shown_at, acked_at "
            f"FROM message_receipts WHERE agent_id = ? AND win_user = ? "
            f"AND occurrence_id IN ({marks})",
            (agent_id, win_user, *occurrence_ids),
        ) as cur:
            return {r["occurrence_id"]: dict(r) for r in await cur.fetchall()}


async def touch_receipt(occurrence_id: int, agent_id: str, win_user: str, event: str):
    """event: delivered | shown | acked. Setzt den Zeitstempel nur einmal
    (erster Zeitpunkt zaehlt); acked impliziert shown."""
    col = {"delivered": "delivered_at", "shown": "shown_at", "acked": "acked_at"}[event]
    async with _db() as db:
        await db.execute(
            "INSERT OR IGNORE INTO message_receipts "
            "(occurrence_id, agent_id, win_user, delivered_at) "
            "VALUES (?, ?, ?, datetime('now'))",
            (occurrence_id, agent_id, win_user),
        )
        await db.execute(
            f"UPDATE message_receipts SET {col} = COALESCE({col}, datetime('now')) "
            "WHERE occurrence_id = ? AND agent_id = ? AND win_user = ?",
            (occurrence_id, agent_id, win_user),
        )
        if event == "acked":
            await db.execute(
                "UPDATE message_receipts SET shown_at = COALESCE(shown_at, datetime('now')) "
                "WHERE occurrence_id = ? AND agent_id = ? AND win_user = ?",
                (occurrence_id, agent_id, win_user),
            )
        await db.commit()


async def get_message_history_for_user(agent_id: str, win_user: str,
                                       days: int = 30) -> list[dict]:
    """Zugestellte Mitteilungen dieses Users (Kiosk-Tab), neueste zuerst."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT o.id AS occurrence_id, o.fire_at, m.header, m.title, m.body, "
            "m.severity, m.link_url, m.link_label, r.shown_at, r.acked_at "
            "FROM message_receipts r "
            "JOIN message_occurrences o ON o.id = r.occurrence_id "
            "JOIN messages m ON m.id = o.message_id "
            "WHERE r.agent_id = ? AND r.win_user = ? "
            "AND o.fire_at >= datetime('now', ?) "
            "ORDER BY o.fire_at DESC LIMIT 100",
            (agent_id, win_user, f"-{int(days)} days"),
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


# Zielgruppen-Auswertung: Rohdaten fuer messages.evaluate_group

async def get_target_agents() -> list[dict]:
    """Alle nicht gebannten Agents mit den Feldern, die Regeln brauchen."""
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT a.agent_id, a.hostname, a.ring, a.client_version "
            "FROM agents a LEFT JOIN agent_blocklist b ON b.agent_id = a.agent_id "
            "WHERE b.agent_id IS NULL"
        ) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get_software_rows(ident: str) -> list[dict]:
    """Installationszeilen einer Software ueber alle Quellen (winget, choco,
    eigene Pakete). ident = winget-ID, choco-Name oder Paketname."""
    out: list[dict] = []
    async with _db() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT agent_id, installed_version, available_version FROM agent_winget_state "
            "WHERE winget_id = ? COLLATE NOCASE",
            (ident,),
        ) as cur:
            out += [dict(r, source="winget") for r in await cur.fetchall()]
        async with db.execute(
            "SELECT agent_id, installed_version, available_version FROM agent_choco_state "
            "WHERE choco_name = ? COLLATE NOCASE",
            (ident,),
        ) as cur:
            out += [dict(r, source="choco") for r in await cur.fetchall()]
        async with db.execute(
            "SELECT i.agent_id, v.version_label AS installed_version, "
            "CASE WHEN p.current_version_id IS NOT NULL "
            "      AND (i.version_id IS NULL OR i.version_id != p.current_version_id) "
            "     THEN 1 ELSE 0 END AS custom_outdated "
            "FROM agent_installations i JOIN packages p ON p.name = i.package_name "
            "LEFT JOIN package_versions v ON v.id = i.version_id "
            "WHERE i.package_name = ? COLLATE NOCASE",
            (ident,),
        ) as cur:
            out += [dict(r, source="custom") for r in await cur.fetchall()]
    return out


async def get_profile_agent_ids(profile_id: int) -> set[str]:
    async with _db() as db:
        async with db.execute(
            "SELECT agent_id FROM agent_profiles WHERE profile_id = ?", (profile_id,)
        ) as cur:
            return {r[0] for r in await cur.fetchall()}
