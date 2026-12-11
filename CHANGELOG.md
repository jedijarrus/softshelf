# Changelog

Version-by-Version-Historie. Für architekturelle Details siehe `ARCHITEKTUR.md`.

Format: inspired by Keep-a-Changelog. Jede Version hat Gruppen
*Added / Changed / Fixed / Security*.

---

## [Unreleased]

### Added

- **Windows Updates: Freigabe aus dem RMM.** Der Abgleich holt pro Rechner
  zusätzlich die gültige Patch-Einstellung (Policy, freigegebene
  Schweregrade, Zeitplan, Neustart, letzter Installationsauftrag, Zeitzone).
  Neuer Kasten „Freigabe im RMM“ über den Kacheln: Policy mit Rechnerzahl,
  was freigegeben wird, wann installiert wird, nächster Termin, Neustart und
  wie viele Rechner den letzten Termin verpasst haben. Pro Rechner neue
  Spalte „Nächster Termin“, „verpasst“ wenn beim letzten Termin schon
  freigegebene Updates offen waren und das RMM seitdem keine Installation
  angestoßen hat (Rechner war nicht online); dazu Filter „Termin verpasst“.
  Das Agent-Detail zeigt die Einstellung und den nächsten Termin.
  „Offen“ und „Fehlt auf“ zählen nur noch freigegebene, nicht installierte
  Updates (nur die installiert das RMM); gefundene, noch nicht freigegebene
  stehen grau daneben („noch nicht freigegeben“), in der Ansicht nach Update
  in der neuen Spalte Freigabe, im aufgeklappten Rechner in einem eigenen
  Abschnitt. „Installieren“ und „Alle installieren“ richten sich danach.
  Neue Spalten `agent_winupdates.approved_at`,
  `agent_winupdate_meta.patch_policy` / `rmm_installed_at` / `rmm_timezone`.
- **Benutzer neben dem Rechnernamen.** Im Tab „Windows Updates“ steht hinter
  jedem Rechner der angemeldete Benutzer (auch in der Ansicht nach Update,
  dort in Klammern), die Suche findet auch Benutzernamen. Die Rechner-
  Detailansicht zeigt den Benutzer oben neben dem Namen; vorher war die
  Anzeige dort vorgesehen, bekam den Benutzer aber nie. Bei einem Direktlink
  auf einen Rechner kommen Name und Benutzer jetzt aus der Software-Antwort.
- **Tab „Windows Updates“.** Unter Flotte: pro registriertem Rechner die
  offenen Windows-Updates aus dem RMM, nach Schweregrad, mit
  fehlgeschlagenen, letzter Installation, „Neustart nötig“ und Online-Status.
  Kacheln und Filter (offen, kritisch, Neustart, fehlgeschlagen), Zeile
  aufklappen zeigt die KBs. Umschalter „Updates“ gruppiert nach KB mit den
  betroffenen Rechnern. „Suchen“ und „Installieren“ pro Rechner sowie „Alle
  installieren“ stoßen das im RMM an (nur Rechner, die dort online sind);
  Freigabe, Zeitplan und Neustart bleiben bei der Patch-Policy des RMM. Den
  Stand holt ein stündlicher Abgleich (`winupdate_sync.py`, Tabellen
  `agent_winupdates` / `agent_winupdate_meta`), nach Suche/Installation wird
  der Rechner zusätzlich verzögert nachgezogen. Das Agent-Detail hat einen
  eigenen Abschnitt „Windows Updates“. Voraussetzung: Der API-Key braucht im
  RMM die Berechtigung „Manage Windows Updates“, sonst zeigt der Tab einen
  Hinweis und nur die Flags aus der Agent-Liste.
- **Startseite: offene Updates pro Rechner.** Neues Panel unter den KPIs:
  jeder Rechner mit offenen Updates, die meisten zuerst, mit Ring,
  Online-Status, den betroffenen Programmen (freigegeben / nicht
  freigegebene winget-Programme / mit Rollout) und den gerade laufenden
  Aktionen. „Updaten“ pro Zeile reiht alle Updates dieses Rechners ein;
  „Alle Rechner updaten“ reiht nach Bestätigung alles flottenweit ein
  (Priorität bulk, Einzelaktionen laufen vor). Pakete mit gestaffeltem
  Rollout bleiben dabei außen vor, die laufen weiter über die Ringe.
  Gezählt wird nur aus der DB (`GET /admin/api/updates-overview`,
  `POST /admin/api/update-all-agents`), ohne RMM-Aufruf pro Rechner.

### Changed

- **Aktionen nach letzter Aktivität sortierbar.** Neue Auswahl im
  Aktionen-Tab: „Letzte Aktivität“ (Standard) zeigt zuletzt veränderte
  Aktionen oben (abgeschlossen, sonst gestartet, sonst erstellt), „Neueste
  zuerst“ sortiert wie bisher nach Erstellung. Die Zeitspalte folgt der
  Sortierung, der Tooltip zeigt Erstellt/Gestartet/Abgeschlossen. Die Wahl
  bleibt im Browser gespeichert. API: `GET /admin/api/action-log?sort=activity|created`.
- **„Alle updaten“ im Agent-Detail nutzt dieselbe Liste wie die
  Startseite** (`database.get_pending_updates`) statt der Software-Liste aus
  dem RMM: Zahl im Panel und eingereihte Updates stimmen überein. Eigene
  Pakete mit älterer Version zählen jetzt auch dann als Update, wenn der
  RMM-Software-Scan sie bereits kennt.
- **Prozess-Check auch für choco-Pakete.** Das Feld „Prozess-Check vor
  Install“ gab es nur für winget. Jetzt prüft auch ein choco-Install oder
  -Update vorher, ob einer der eingetragenen Prozesse läuft, und bricht dann
  vor dem Download mit Exit 9020 ab („Das Programm ist noch geöffnet“). Ein
  Paket, dessen Setup bei offenen Programmen abbricht, lädt so nicht erst
  mehrere Gigabyte herunter.
- **Software-Inventur tagsüber statt nachts.** Die Scans um 02:00 (winget)
  und 02:15 UTC (choco) liefen nur auf Rechnern, deren Kiosk sich in den
  letzten 5 Minuten gemeldet hatte — nachts also fast keinen. Jetzt prüft
  ein Job alle 15 Minuten, welche registrierten Rechner in Tactical online
  sind, und scannt die fälligen (winget, danach choco): einmal am Tag
  (nach 20 Stunden), nach einem Fehlschlag nach 2 Stunden erneut, ab 7
  Fehlschlägen in Folge nur noch alle 24 Stunden statt gar nicht mehr.
  Höchstens 30 Rechner pro Lauf, die ältesten zuerst. Neue Spalten
  `agent_scan_meta.auto_scan_at` / `auto_scan_failures` (Migration beim
  Start). `POST /admin/api/winget/run-nightly` scannt jetzt sofort alle
  online Rechner.
- **Enrichment (02:30) über alle Rechner.** Die Software-Liste kommt aus
  Tactical und ist auch abrufbar, wenn der Rechner aus ist; bisher wurden
  nur Rechner mit laufendem Kiosk abgefragt.
- **Neue Benutzer starten mit der Rolle Mitteilungen statt viewer.** Wer sich
  zum ersten Mal per Entra-SSO anmeldet, bekommt die Rolle `messages` (nur
  Mitteilungen und Zielgruppen, sieht sonst nichts); auch die Einladung hat
  sie vorausgewählt. Bestehende Benutzer behalten ihre Rolle. Hinweis: Damit
  kann jede Person, die in Entra der Softshelf-App zugewiesen ist, sofort
  Mitteilungen an die Geräte schicken.
- **Empfängerliste einer Mitteilung übersichtlich.** Das Detail-Fenster
  scrollt innen, Titel und Schaltflächen bleiben sichtbar. Die Empfänger
  stehen in einer eigenen Liste mit festem Kopf, Filtern (Alle / Nicht
  gesehen / Nicht zugestellt / Gesehen, bei Kritisch: bestätigt) samt
  Anzahl, Suche nach Gerät oder Benutzer und Uhrzeiten statt „zugestellt“ /
  „gesehen“. Nicht gesehene stehen oben; nicht zugestellte Geräte sind
  eigene Zeilen statt einer Kommaliste.

### Fixed

- **winget-Deinstallation: andere Programme mit gleichem Namensanfang.** Die
  Prüfungen nach der Deinstallation zählten jeden Eintrag der Softwareliste,
  der mit dem Paketnamen beginnt. Die Deinstallation von „Contoso“ endete so
  mit 1603, weil „Contoso Studio“ noch installiert war. Namen anderer Pakete aus
  dem winget-Katalog, die mit dem Paketnamen plus Wort beginnen, zählen jetzt
  nicht mehr dazu. Varianten mit Version, Klammer oder Architektur
  („Contoso 2.1 (x64 de)“) gehören weiter zum Paket.
- **winget-Deinstallation: App-Pakete (MSIX) beim Benutzer.** winget meldete
  unter SYSTEM „Successfully uninstalled“, das für den Benutzer registrierte
  App-Paket blieb aber installiert. Kennt der Katalog einen
  App-Paket-Namen zum Paket, hebt die Deinstallation danach die
  Vorinstallation für neue Benutzer auf und entfernt das Paket bei allen
  Benutzern. Bleibt es irgendwo registriert, endet die Aktion mit Fehler.
  Läuft die App noch, verschwindet sie beim Beenden; der Output sagt das.
- **winget: „kein installiertes Paket gefunden“ landete als Erfolg im Log.**
  Upgrade und Deinstallation werden bei Exit `-1978335212` jetzt nach
  Exit-Code als Fehler gewertet, nicht mehr nach dem englischen Text. Der
  zweite Versuch im Benutzerkontext gibt deutsch aus und lief deshalb als
  „Erfolg“ durch, obwohl nichts passiert war.
- **winget: Programme, die nur im Profil des SYSTEM-Kontos liegen.** Landet
  eine Installation oder ein Update unter SYSTEM nur im eigenen Profil des
  SYSTEM-Kontos (Eintrag in dessen HKCU, keiner in HKLM), meldet die Aktion
  das jetzt als Fehler. Kein Benutzer kann so ein Programm starten, und
  Updates mit `--scope machine` finden es nicht.
- **winget-Deinstallation: Uninstaller im 32-Bit-SYSTEM-Profil.** 32-Bit-
  Setups, die unter SYSTEM liefen (z. B. Burn-Bundles), tragen ihren
  Uninstaller unter `System32\config\systemprofile` ein, die Datei liegt
  durch die WOW64-Umleitung aber unter `SysWOW64`. winget scheiterte mit
  `0x800401f5`. Der ARP-Fallback sucht jetzt auch in HKCU, probiert den
  SysWOW64-Pfad, startet Burn-Bundles mit `/quiet` und überspringt deren
  versteckte Teil-Pakete. Räumt der Fallback alles ab, endet die Aktion als
  Erfolg statt mit dem winget-Fehler.
- **Tray 2.10.1: leeres Mitteilungsfenster, das sich nicht schließen ließ.**
  Die Tray-EXE entpackte sich nach `%TEMP%\_MEI…`. Bei Trays, die tagelang
  liefen, löschte die Windows-Speicheroptimierung dort die nicht geöffneten
  Dateien, darunter die JS-Brücke von pywebview, die bei jedem neuen Fenster
  von der Platte gelesen wird. Neue Fenster (Mitteilung, Kiosk, Neustart-
  Dialog) luden dann ohne Brücke: kein Inhalt, das × ohne Wirkung. Das
  Sicherheitsnetz blendete das Mitteilungsfenster nach 6 s trotzdem ein.
  Jetzt:
  - Die Tray-EXE entpackt sich nach `%LOCALAPPDATA%\<Slug>\runtime`
    (`--runtime-tmpdir`), das die Speicheroptimierung nicht anfasst. Alte
    `_MEI*`-Ordner dort löscht der Tray beim Start, sofern kein laufender
    Tray sie nutzt (Probe: `python3*.dll` lässt sich löschen).
  - Meldet sich ein Mitteilungsfenster nicht binnen 10 s (keine JS-Brücke),
    wird es nie eingeblendet, sondern still geschlossen und protokolliert —
    ohne neuen Versuch.
  - `tray.log` protokolliert, wie eine Mitteilung geschlossen wurde (Kreuz,
    Esc, Schaltfläche, Zeitablauf, Fenster) und den Entpack-Ordner beim Start.

- **winget meldete Erfolg, ohne zu laufen.** Stand der App-Alias-Ordner
  eines Benutzers (`C:\Users\<name>\AppData\Local\Microsoft\WindowsApps`)
  im Maschinen-PATH, nahm die winget-Suche unter SYSTEM diesen Alias. Der
  laesst sich nur vom Benutzer selbst starten; der Aufruf scheiterte ohne
  Exit-Code, und die Aktion ging nach wenigen Sekunden ohne winget-Ausgabe
  als Erfolg durch. Die Inventur meldete auf solchen Rechnern eine leere
  Liste, alle winget-Programme galten als nicht installiert. Jetzt nimmt
  `Find-WingetExe` einen App-Alias nur aus dem eigenen Profil und sonst das
  winget aus `C:\Program Files\WindowsApps`. Startet winget trotzdem nicht,
  endet die Aktion mit Exit-Code 9032 („winget ließ sich auf dem Gerät
  nicht starten“), und die Inventur meldet einen Fehler statt den Stand zu
  leeren.
- **Primär-Buttons im Dark-Theme lesbar.** `.btn-primary` hatte feste weiße
  Schrift auf `var(--fg)` — im Dark-Theme hell auf hell. Die Schrift nimmt
  jetzt `var(--bg)`.
- **Updates stehen schon in der Warteschlange als Update.** Einzel-Update
  und „Alle updaten“ im Agent-Detail, Push-Update, Rollouts und Vormerken
  für offline Rechner reihten freigegebene winget- und choco-Pakete als
  `install` ein; erst beim Zustellen wurde daraus `upgrade`. Warteschlange
  und Verlauf zeigten so „Install“ für ein Update. Die Aktion wird jetzt
  schon beim Einreihen genauso bestimmt wie beim Zustellen
  (`intended_install_action`).
- **choco-Updates installieren wirklich.** Kiosk-„Updaten“, Push-Update und
  Rollouts schickten für choco-Pakete `choco install`; choco aktualisiert ein
  installiertes Paket damit nicht, sondern meldet „already installed … try
  upgrade“ mit Exit 0 — der Lauf galt als erfolgreich, die alte Version blieb.
  Meldet der Scan ein Update, läuft jetzt `choco upgrade` (mit gepinnter
  Version, falls gesetzt); Reinstall bleibt `choco install --force`, eine
  Neuinstallation `choco install`. „… is the latest version available“ gilt
  als Erfolg, ein per `choco pin` festgehaltenes Paket als Fehler.

- **winget-Update mit anderer Installer-Technologie wird nicht mehr täglich
  angeboten.** Nennt das Manifest der neuen Version einen anderen
  Installer-Typ als die installierte („install technology is different“,
  Exit -1978335090), verlangt winget Deinstallieren und Neuinstallieren. Das
  macht der Server bewusst nicht von selbst: Steht die neue Version etwa als
  `portable` im Katalog (die installierte als `exe`), legte eine Neuinstallation nur
  den Installer ab und das Programm wäre weg. Stattdessen bekommt der Rechner
  diese Version nicht mehr angeboten, bis eine neuere erscheint
  (`winget_not_applicable`, wie bei „passt nicht zu diesem System“); der
  Fehler im Protokoll sagt das dazu.
- **winget-Update „passt nicht zu diesem System“ wird wiederholt statt
  täglich neu angeboten.** Lehnt winget ein vorhandenes Update ab („does not
  apply to your system or requirements“, Exit -1978335189), versucht der
  Server es einmal ohne `--scope machine` und dann zusätzlich mit
  `--locale en-US`. Belegt an draw.io 32.4.1 → 32.7.4 (das neue Manifest
  nennt für den NSIS-Installer keine Scope mehr, `--scope machine` verwarf
  ihn) und Parallels Client 21.2 → 22.0 (winget hielt die Sprache des
  deutschen MSI fest, das Manifest bietet nur en-US; der Installer enthält
  Deutsch, die Produktsprache bleibt 1031). Scheitert auch die zweite
  Wiederholung, bekommt der Rechner diese Version nicht mehr angeboten, bis
  eine neuere erscheint (neue Tabelle `winget_not_applicable`, beim Scan in
  `replace_agent_winget_state` angewandt: kein Kiosk-Angebot, kein
  Rollout-Ziel). Der erste Versuch steht dann als „erneut versucht“, nicht
  als Fehler. `_build_winget_command` kennt dafür `locale`.
- **winget-Update pro Benutzer installierter Programme.** Findet winget unter
  SYSTEM das Programm nicht („No installed package found matching input
  criteria“, Exit -1978335212: Bitwarden, Python, IntelliJ, Miro), wiederholt
  der Server das Update einmal im Kontext des angemeldeten Benutzers – wie
  seit ffcad9e schon die Deinstallation.
- **Rolle viewer: Admin-UI wieder bedienbar.** Die Viewer-Sperre im CSS
  deaktivierte Knöpfe über Teilwörter im Klick-Handler und über die Klasse
  `.btn-primary`. Dadurch waren für Viewer auch das Benutzer-Menü
  (`toggleUserMenu` — kein Abmelden, kein Passwort ändern), der Tab Pakete
  (`switchTab('packages')`), der CSV-Export, Hilfe und Theme, Ausklapp-
  Elemente, die Suche und das Schließen/Kopieren in Dialogen gesperrt. Jetzt
  sperrt eine Liste der schreibenden Aktions-Handler (Präfix-Treffer). Der
  Server bleibt maßgeblich und lehnt schreibende Aufrufe von Viewern weiter ab.
- **Eigenes Passwort ändern für jede Rolle.** `POST
  /admin/api/users/me/change-password` lehnte der Server für viewer mit 403
  ab. Jetzt darf jede Rolle per Browser-Session ihr eigenes Passwort ändern
  (nicht per API-Token); der Endpoint prüft das alte Passwort wie bisher.
- **Hilfe zeigt die laufende Version.** Der Kopf des Admin-Handbuchs stand
  fest auf „Version 2.6.0 · Stand 28. Mai 2026“. Jetzt setzt der Server die
  Version des Proxys ein (`{{SF_VERSION}}`).

- **Deinstallation eines Programms, das schon weg ist, ist kein Fehler
  mehr.** winget: Findet winget kein installiertes Paket und steht das
  Programm in keiner Softwareliste (HKLM, HKCU, geladene Benutzer-Hives), ist
  das Ziel erreicht — Erfolg mit dem Hinweis „nicht (mehr) installiert“, der
  Installations-Eintrag wird gelöscht. Steht es noch irgendwo, bleibt es beim
  Fehler und dem Retry im User-Kontext. Eigene Pakete: Fehlt die
  Uninstaller-Datei am Anfang des Uninstall-Befehls (z. B. `unins000.exe`)
  und findet die Erkennung die Software nicht, ist das ebenfalls Erfolg;
  steht sie noch in der Registry, kommt eine klare Meldung statt cmd-Exit 1.
  Vorher blieben solche Geister-Einträge im Kiosk stehen und jede
  Deinstallation scheiterte erneut.
- **Deinstallation per-user installierter winget-Pakete.** Wurde ein Paket
  nur im User-Kontext installiert (der Install-Retry bei „kein passender
  Installer“), fand winget es als SYSTEM nicht wieder und die
  Deinstallation endete mit -1978335212 („kein installiertes Paket gefunden“).
  Jetzt wird sie dann einmal im Kontext des angemeldeten Users wiederholt —
  wie schon der Install-Retry. Nicht, wenn schon der erste Versuch als User
  lief (Scope „user“, msstore).
- **Ein Versuch mit Retry ist kein Fehler mehr.** Folgt einem Fehlschlag ein
  Retry (winget per-user bei Install/Upgrade/Downgrade/Uninstall, choco
  `.install`), steht der erste Versuch jetzt als „Erneut versucht“ im
  Protokoll statt als Fehler, sein Fehler-Banner wird entfernt und der
  Kiosk-Verlauf blendet ihn aus. Als Fehler erscheint erst der Retry, wenn
  auch er scheitert. Retries übernehmen `triggered_by` des Originals (Kiosk-
  Verlauf: eigene Aktion statt „durch IT“).

- **winget Scope „user“ läuft jetzt wirklich im User-Kontext.** Bisher ließ
  Scope `user` nur `--scope machine` weg, installiert wurde trotzdem als
  SYSTEM. Per-user-Installer wie Squirrel-Apps landeten dadurch im
  SYSTEM-Profil und hingen an einem unsichtbaren Fehlerdialog beim Anlegen
  der Verknüpfungen, die Aktion stand bis zum Watchdog auf „Läuft“.
  Install, Upgrade, Downgrade und Uninstall (auch Ad-hoc aus dem
  Agent-Detail) nutzen jetzt `run_as_user`, wie in der Hilfe beschrieben.

- **Proxy-Neustart bricht keine laufenden Installationen mehr ab.** Bisher
  wurden beim Start alle offenen Aktionen auf Fehler gesetzt und alle
  Skripte gelöscht; die nächste Installation lief dann parallel (1618).
  Jetzt bleiben laufende Aktionen beim Watchdog, nie zugestellte gehen
  zurück in die Warteschlange (Grund „Neustart“), Skripte werden erst nach
  4 Stunden gelöscht. Workflows stellen einen laufenden Schritt nach dem
  Neustart oder beim Fortsetzen nicht erneut zu, ein wartender Neustart-
  Schritt behält Verschiebungen und Dialog.
- **Neustart-Schritt:** Der Callback nach dem Neustart prüft die Boot-Zeit
  (Ab-/Anmelden zählt nicht mehr als Neustart), `retry:N` behält den
  Zähler, „Jetzt neu starten“/„Verschieben“ wirken nur auf Neustart-
  Schritte, `max_deferrals = 0` gilt, der Countdown läuft nach Uhrzeit
  statt nach Timer-Ticks.
- **Rollouts:** Ein abgebrochener Rollout startet nicht mehr automatisch
  mit derselben Zielversion neu. Das Fehler-Gate für die nächste Phase
  zählt Rechner, deren letzte Aktion für dieses Paket seit Rollout-Start
  fehlschlug (statt der letzten beliebigen Aktion des Rechners).
- **Warteschlange/Watchdog:** Retry-Einträge bekommen Lane und Priorität
  (hingen sonst bis zu 7 Tage auf „eingereiht“). Der Watchdog wartet bei
  eigenen Paketen mindestens deren Install-/Uninstall-Timeout, greift auch
  bei pausierten Workflows (außer beim wartenden Neustart), das nächtliche
  Aufräumen misst ab Claim statt ab Erstellung. Workflow-Schritte, deren
  Aktion schon zu einem anderen Run gehört, schlagen sofort fehl statt bis
  zur Deadline zu hängen. 502/503/429 von Tactical beim Agent-Check →
  Warteschlange statt Fehler.
- **Ergebnis-Auswertung:** winget „No package found“ bei Install gilt als
  Fehler. Eigene Pakete mit 1603 und „Post-Verify: OK“ gelten nur als
  Erfolg, wenn die gefundene Version der Paketversion entspricht.
  `ReadTimeout` beim per-user-Retry gilt als laufend statt als Fehler.
  Uninstall-Post-Check: Apostroph und `-like`-Sonderzeichen nicht mehr
  doppelt escaped.
- **Versionsvergleich:** Release > Pre-Release, Zahl > Text
  (`winget_catalog._version_key`).
- **choco-Scan** überschreibt den winget-Scanstatus nicht mehr mit „ok“.
- **`log_retention_days`** gilt jetzt auch für das Aktionen-Log (Standard
  90 Tage statt fest 30).
- **Health-Check „Build“** schickt die Builder-Auth mit (war immer 403).
- **Tray/Setup:** Fenster-Referenzen werden beim Schließen nur gelöscht,
  wenn es das eigene Fenster ist. Setup beendet vor dem Update nur
  Tray-Instanzen in Session 0, die Trays angemeldeter Benutzer bleiben;
  Kopieren über eine laufende EXE wird abgefangen.

### Security

- **Kein SYSTEM-Code mehr aus Benutzer-beschreibbaren Pfaden.** Skripte,
  Installer, Programmordner, Workflow-Skripte und Tray-Setup laufen unter
  SYSTEM in einem eigenen Auftragsordner (`sf-job-<guid>`, ACL nur SYSTEM
  und Administratoren); Setup und Skripte rufen Systemprogramme mit
  absolutem Pfad auf. Das Bootstrap prüft die SHA-256-Summe des geladenen
  Skripts, bevor es läuft.
- **PowerShell-Quoting:** Skripte werden mit UTF-8-BOM geschrieben,
  `_ps_quote` verdoppelt auch typografische Apostrophe, gekürzt wird vor
  dem Escapen.
- **Rollen:** Workflows (enthalten SYSTEM-Skripte) nur noch für admin,
  Step-Payload wird serverseitig je Typ validiert, Werte im Editor
  escaped. Operator-Ausnahmen werden gegen die Routen-Vorlage geprüft statt
  gegen das Pfadende. Paketdateien herunterladen nur noch admin.
- **Einladungs-Links** sieht nur ein Admin in der Browser-Session.
  Einladungs-Token und `job_id` (Callback/Skript) stehen im Audit-Log nur
  gekürzt, `job_id` kommt in keiner Admin-API-Antwort mehr vor.
- **Kiosk-Guard** prüft auch per API ausgeblendete Pakete und gestaffelte
  Rollouts (kein Vorziehen von Updates).
- **Uninstall-Fallback (ARP)** trifft nur noch den Programmnamen plus
  Versions-/Architektur-Zusatz („Zoom“ nicht mehr „Zoom Rooms“).
- **Abhängigkeiten:** FastAPI 0.116.1 / Starlette 0.47.2, python-multipart
  0.0.20, Jinja2 3.1.6, cryptography 44.0.1. Body-Limit ohne Anmeldung
  (2 MB, Callback 8 MB), Agent-Ausgabe auf 512 KB gekürzt.
- **SSO:** JWKS-Abruf im Thread, Neuladen bei unbekannter Key-ID höchstens
  alle 5 Minuten, Rate-Limit auf die Token-Prüfung.
- **Login/Sessions:** gleiche Laufzeit bei unbekanntem Benutzer;
  Passwort-Reset beendet die übrigen Sessions des Benutzers. Widerrufene
  Machine-Tokens bleiben nach Löschen und Neuregistrierung ungültig.
- **Audit-Log** mit handelndem Benutzer (Spalte und Filter) und echter
  Client-IP hinter dem Reverse-Proxy; Landing-Seiten und Rate-Limiter
  werten `X-Forwarded-For` gleich aus.
- **Header:** `nosniff`, `frame-ancestors 'self'`, `Referrer-Policy`;
  `/openapi.json` abgeschaltet.
- **Exporte:** Formel-Injection in XLSX und CSV verhindert.
- **Tray:** Benutzername aus dem Prozess-Token statt `%USERNAME%`,
  Neuinstallations-Link nur `https://`, `escAttr` escaped `&`.
- **winget/choco unter SYSTEM** zuerst aus festen Installationspfaden statt
  aus dem `PATH`.
- **Builder:** eigenes `BUILD_SHARED_SECRET` möglich (Fallback
  `SECRET_KEY`); `.dockerignore` im Repo-Root hält `.env` und Daten aus
  dem Build-Kontext.

## [2.11.0] – 2026-10-26

Rolle „Mitteilungen“, Excel-Export und Komfort im Mitteilungs-Editor. Nur
Server, der Tray bleibt unverändert.

### Added

- **Rolle „Mitteilungen“** (`messages`): darf Mitteilungen und Zielgruppen
  verwalten, Quittungen ansehen und exportieren — sonst nichts, auch kein
  Lesen anderer Bereiche (403). Im Admin-UI sieht die Rolle nur die Seiten
  Mitteilungen und Hilfe. Wählbar im Benutzer-Tab und bei Einladungen.
- **Excel-Export** einer Mitteilung (Detail → „Excel-Export“): Blatt
  *Übersicht* mit Kopfdaten und einer Zeile je Ausgabe, Blatt *Empfänger* mit
  einer Zeile je Ausgabe × Gerät × Windows-Benutzer (Status, Zeitstempel,
  Tray-Version). Zielgeräte ohne Rückmeldung erscheinen als „Nicht zugestellt“.
  Neue Abhängigkeit `openpyxl`.
- **Zielgeräte-Snapshot je Ausgabe** (`message_occurrences.target_ids`):
  Zielgeräte einer Ausgabe = Gruppe zum Ausgabezeitpunkt ∪ Geräte mit
  Rückmeldung. Dynamische Gruppen, die schrumpfen, verfälschen alte Ausgaben
  dadurch nicht mehr. Ausgaben vor 2.11 nutzen weiter die aktuelle Gruppe.
- `GET /admin/api/messages/refs`: schlanke Geräte- und Profilliste für den
  Editor; ersetzt dort `/admin/api/agents` + `/admin/api/profiles`.

### Changed

- **SSO-Rollen werden in Softshelf gepflegt:** Ein Entra-Login überschreibt
  die Rolle nicht mehr mit `admin`. Entra entscheidet nur, wer sich anmelden
  darf (Enterprise-App-Zuweisung, `GRAPH_REQUIRED_ROLE`). Bestehende Benutzer
  behalten ihre Rolle, neue SSO-Benutzer starten als `viewer`.
- Der letzte aktive Admin lässt sich nicht mehr herabstufen. Die Sperren für
  Deaktivieren/Löschen zählen jetzt nur noch Admins (vorher alle aktiven
  Benutzer).

- **Zielgruppen-Editor:** Die feste Geräteliste lässt sich nach Hostname und
  Benutzer durchsuchen (Enter wählt den ersten Treffer, Esc leert die Suche).
  Ausgewählte Geräte stehen oben als Chips, gesperrte oder gelöschte Geräte
  sind dort markiert und entfernbar.
- **Mitteilungs-Editor:** Neuer Bereich *Empfänger* zeigt, an welche Geräte die
  Mitteilung mit der gewählten Zielgruppe geht, inkl. Benutzer und Hinweis auf
  Geräte mit Tray vor 2.10.0.
- **Clients:** Filter *Online* (letzter Kontakt RMM unter 5 Minuten), kombinierbar
  mit den Versions-Filtern.

## [2.10.0] – 2026-10-26

Mitteilungen an die Benutzer (Server + Tray 2.10.0).

### Added

- **Mitteilungen** (Admin → Verwaltung → Mitteilungen): Hinweise an die
  Benutzer in drei Stufen — *Info* (kompaktes Fenster unten rechts, schließt
  nach 10 s), *Wichtig* (Hinweisfenster unten rechts, schließt nach 60 s oder
  per Klick) und
  *Kritisch* (Fenster in der Bildschirmmitte, muss mit „Verstanden"
  bestätigt werden und erscheint bis dahin nach jeder Anmeldung erneut).
  Kopfzeile, Titel, Text und optionaler https-Link frei wählbar; Editor mit
  Live-Vorschau.
- **Zeitplan**: einmalig (sofort oder geplant) oder wiederkehrend
  (täglich/werktags, wöchentlich an Wochentagen, monatlich am Tag X oder
  „erster Montag"), jeweils mit Uhrzeit (Europe/Berlin), optionalem Ende und
  Anzeigedauer je Ausgabe. Jeder Termin ist eine eigene Ausgabe mit eigenen
  Quittungen; nach Ausfallzeiten wird nur der jüngste Termin nachgeholt.
- **Zielgruppen**: Standard „Alle Geräte"; zusätzlich feste Gerätelisten oder
  dynamische Gruppen nach Regeln (Software installiert / nicht installiert /
  veraltet / Version kleiner als, Tray-Version, Profil, Ring,
  Hostname-Muster). Dynamische Gruppen werden bei der Zustellung ausgewertet
  — „Litware veraltet" verschwindet nach dem Update von selbst.
- **Quittungen** pro Gerät und Windows-Benutzer (zugestellt / gesehen /
  bestätigt) im Detail jeder Ausgabe, inklusive Liste der Geräte, die die
  Mitteilung noch nicht bekommen haben, und Hinweis auf Zielgeräte mit zu
  altem Tray.
- Pausieren, Fortsetzen, Zurückziehen und Duplizieren von Mitteilungen.
- **Kiosk-Tab „Mitteilungen"** mit Zähler für Neues; kritische Mitteilungen
  lassen sich dort ebenfalls bestätigen.
- Neue Endpoints: `GET /api/v1/messages`,
  `POST /api/v1/messages/{id}/receipt`, `/admin/api/messages*`,
  `/admin/api/target-groups*`. Offene Mitteilungen kommen über den
  bestehenden Health-Poll (`messages`), ältere Trays ignorieren das Feld.
- Ersetzt Benachrichtigungs-Skripte per RMM (z. B. BurntToast-Toasts).

---

## [2.9.4] – 2026-10-19

Tray-Massenupdate robust (nur Backend, Tray bleibt 2.9.3).

### Fixed

- Massen-Tray-Update scheiterte seit 2.9.0 auf vielen Geräten mit Setup-Exit 1
  („Zu viele Versuche"): Seit dem Umbau auf die Warteschlange starteten alle
  Setups gleichzeitig, jedes registriert sich neu, und `/api/v1/register` ist
  auf 5/min pro Client-IP begrenzt — hinter einem Reverse-Proxy ohne
  `trusted_proxies`-Eintrag teilt sich die ganze Flotte eine IP. Danach war
  der Tray beendet und wurde nicht neu gestartet.
- Tray-Updates laufen jetzt flottenweit gedrosselt (max. 3 gleichzeitig,
  4 Starts/min, Wartegrund „Wartet auf freien Update-Platz").
- Update-Script: Tray wird erst nach erfolgreichem Download beendet; bei
  „Zu viele Versuche" bis zu 3 Versuche mit 75 s Pause; der Fehlergrund des
  Setups steht im Output; scheitert das Setup endgültig, wird der Tray in
  der Sitzung des angemeldeten Benutzers wieder gestartet.

---

## [2.9.3] – 2026-10-19

Aussagekräftige Fehlergründe, aufgeräumter Kiosk-Kopf.

### Changed

- winget/choco-Fehler: Der Fehlertext enthält die aussagekräftigen Zeilen aus
  dem Output (z. B. „Files modified by the installer are currently in use…“)
  statt nur „winget beendete mit ExitCode …“. Wrapper-Meldungen und
  Fortschrittsbalken werden ausgefiltert.
- Kiosk-Verlauf: „Technische Details“ zeigen den kompletten Output. Klartext
  für die winget-Installationscodes 0x8A1501xx (Programm noch geöffnet,
  Neustart nötig, kein Speicherplatz, …).
- Übersprungene Installationen speichern ihren Grund. Der Neustart-Check
  nennt, was aussteht (Windows Update / Windows-Komponenten); im Kiosk steht
  „Übersprungen: Auf dem Gerät steht ein Neustart aus …“.
- Tray 2.9.3: Kopfzeile nur noch mit Tabs (Unterstrich auf der Trennlinie,
  scrollt statt abzuschneiden), Verbindungsstatus in der Fußzeile neben der
  Version, Fehlerzähler am Verlauf-Tab rot.

### Fixed

- Agent-Detail „Alle updaten" hat praktisch nie etwas getan: Das Banner zählt
  alle Einträge mit Update, der Button baute seine Liste aber separat — nicht
  freigegebene winget-Programme wurden übersprungen, choco-Pakete lowercase
  gesucht (nicht gefunden), eigene Pakete ignoriert. Jetzt nimmt der Button
  genau die Liste des Banners: freigegebene Pakete über den normalen Weg,
  nicht freigegebene winget-Programme per `winget upgrade --id` (ohne
  `--scope machine`). Alles läuft über die Warteschlange, der Toast nennt
  eingereihte und übersprungene Updates.

### Hinweis

- Der Neustart-Check prüft `PendingFileRenameOperations` faktisch nicht
  (`Test-Path` auf einen Registry-Wert ist immer falsch). Unverändert
  belassen — eingeschaltet würde er auf vielen Geräten dauerhaft blockieren.

---

## [2.9.2] – 2026-10-19

Kiosk-Verlauf mit Fehlergrund, Exit-Codes bei eigenen Paketen.

### Added

- Tray: Tab **„Verlauf"** mit den Aktionen der letzten 30 Tage (Status, Zeit,
  „durch IT"), bei Fehlern ein Grund in Klartext plus aufklappbare technische
  Details. Zähler am Tab für Fehler der letzten 24 h. Schlägt eine eigene
  Aktion fehl, erscheint zusätzlich ein Hinweis mit dem Grund.
- Endpoint `GET /api/v1/history` (Machine-Token). Klartext für gängige
  MSI-/winget-Codes und typische Meldungen (Zeitüberschreitung, Paket nicht
  gefunden, Download fehlgeschlagen). Workflow-Skripte bleiben ausgeblendet.

### Fixed

- Eigene Pakete: 1641 zählt wie 3010 als Erfolg. Ein abweichender Exit-Code
  zählt als Erfolg, wenn Post-Verify das Produkt findet und es vorher nicht
  installiert war (bzw. bei 1603 und 129). Betraf Hersteller-Installer, die
  mit 129 enden, wenn sie Arbeit für den nächsten Neustart eingeplant haben —
  die Installation war erfolgreich, wurde aber als Fehler gemeldet. Ein
  gescheitertes Update über eine alte Version bleibt ein Fehler.

---

## [2.9.1] – 2026-10-19

Tray-Client 2.9.1 (nur Client, Backend unverändert 2.9.0).

### Fixed

- Tray und Fenster konnten sich gegenseitig verklemmen („Keine Rückmeldung",
  Client offline), wenn das Tray-Symbol angeklickt wurde, während das Fenster
  noch lud. Ursache: pywebview setzt `on_top` direkt aus dem Tray-Thread und
  hält dabei Pythons GIL, während der Fenster-Thread genau diesen GIL braucht.
  Das Fenster wird jetzt per `SetWindowPos`/`SetForegroundWindow` (ctypes,
  gibt den GIL frei) nach vorne geholt.

### Added

- Client-Log `%LOCALAPPDATA%\<Slug>\logs\tray.log` (rotierend, 4 × 1 MB):
  Start, Erreichbarkeit des Servers mit Fehlergrund, Klicks, Aktionen mit
  Serverantwort, Neustart-Anforderungen, unbehandelte Ausnahmen, JS-Fehler
  aus dem Fenster.
- Hänger-Erkennung mit Thread-Dump in `hang-dumps.log`: reagiert ein Fenster
  15 s nicht, oder blockiert Pythons GIL 60 s lang (C-Watchdog von
  `faulthandler`, funktioniert auch bei komplettem Stillstand).

---

## [2.9.0] – 2026-10-19

Installations-Warteschlange pro Agent: nie mehr zwei Installer gleichzeitig.

### Added

- **Warteschlange pro Agent** (`action_queue.py`). Jede Installation,
  Deinstallation, jedes Update, jeder Downgrade und jedes Workflow-Skript wird
  eingereiht; pro Agent läuft genau eine davon. Erweiterungen und
  Client-Updates haben eigene Spuren und warten nicht auf Installer.
  Abgesichert per Partial-UNIQUE-Index `uq_action_log_lane`.
- Abarbeitung ereignisgesteuert: nach Einreihen, Callback, Zustellfehler und
  Watchdog. Der 60-s-Tick ist nur Sicherheitsnetz.
- Prioritäten: Workflow-Fortsetzungen → Klicks (Kiosk/Admin) →
  Bulk/Profil/Rollout → Hintergrundjobs. Gleiche Priorität = FIFO.
- Doppelklick-Schutz: gleiche Aktion für dasselbe Paket liefert den offenen
  Eintrag zurück, eine widersprüchliche Aktion → 409.
- Kiosk: `GET /api/v1/queue` (eigene Einträge mit Position, fremde als
  „IT-Wartung"), `POST /api/v1/queue/{id}/cancel` für eigene wartende
  Einträge. `/api/v1/packages` liefert pro Paket das Feld `op`.
- Admin: Sektion „Warteschlange" im Agent-Detail mit „Vorziehen" und
  „Abbrechen". Endpoints `GET /admin/api/agents/{id}/queue` und
  `POST /admin/api/action-log/{id}/prioritize`.
- Tray 2.9.0: Pakete zeigen „läuft" bzw. „wartet · Position N · nach X".
  Eigene wartende Aktionen lassen sich abbrechen.

### Changed

- Workflow-Install- und Skript-Steps laufen durch die Warteschlange. Eine
  bereits offene gleiche Aktion wird vom Workflow übernommen. Die Step-Frist
  verlängert sich um bis zu 6 h, solange der Step noch wartet.
- Action-Log: Status `queued` heißt jetzt „Wartet".
- Tray-Update läuft über die Warteschlange (eigene Spur) mit Bootstrap +
  Callback statt synchronem `run_command`. Das Registrierungs-Secret steht
  nicht mehr in der Tactical-Befehlshistorie, Massen-Updates blockieren nicht
  mehr Agent für Agent.
- Alle Admin-Massenaktionen (Push-Update, Update-all, Verteilung, Compliance,
  Rollout, Profile) laufen mit Bulk-Priorität, Einzelaktionen am Agent mit
  Klick-Priorität.
- `/api/v1/packages` liefert bei Tactical-Ausfall eine leere Installed-Liste
  statt 502.

### Fixed

- Ein Workflow-Neustart unterbricht keine laufende Installation mehr: der
  Reboot wartet bis zu 60 min auf das Ende und erzwingt ihn erst danach.
- Kiosk respektiert `hide_uninstall` und vollständig ausgeblendete Pakete
  auch serverseitig. Maximal 10 offene Kiosk-Aktionen pro Gerät.
- Watchdog misst ab Zustellung, nicht ab Einreihen.
- Offene Action-Log-Einträge lassen sich nicht mehr löschen (gab sonst den
  Slot frei, während die Installation weiterlief).

---

## [2.8.2] – 2026-08-11

Entra-SSO: App-Rollen-Gate + Admin-Rollenzuweisung.

### Added

- **App-Rollen-Gate** (`GRAPH_REQUIRED_ROLE`): wenn gesetzt, dürfen sich nur
  Nutzer anmelden, deren `roles`-Claim diese Entra-App-Rolle (der *Wert*, nicht
  der Anzeigename) enthält — sonst HTTP 403. Leer = kein Gate.
- SSO-Nutzer mit gültiger Rolle werden als **admin** provisioniert; die Rolle
  wird bei jedem Login aus Azure gesetzt (Azure = Source-of-Truth für SSO-User).
- `verify_azure_id_token` liefert jetzt den `roles`-Claim.

---

## [2.8.1] – 2026-08-11

Admin-UI-SSO auf Microsoft Entra ID (MSAL-Popup) umgestellt.

### Changed

- **Admin-Login-SSO: Server-Redirect-Flow → MSAL-SPA-Popup.** Frontend macht
  `loginPopup`, Backend validiert das `id_token` per JWKS
  (`POST /api/auth/azure/verify`). Public Client, kein Client-Secret noetig.
- **SSO-Config jetzt per ENV** `GRAPH_TENANT_ID` / `GRAPH_CLIENT_ID`
  (+ optional `GRAPH_CLIENT_SECRET`) statt Runtime-Settings. SSO aktiv ⇔ beide
  gesetzt → Passwort-Login deaktiviert (403). Break-glass: Variablen entfernen
  + Restart.
- MSAL.js v3 vendored, same-origin ausgeliefert (`/admin/msal-browser.min.js`).

### Added

- `GET /api/auth/status` (configured/sso/authenticated/user/azure) fuers
  Frontend-MSAL-Setup.

### Removed

- Alter OIDC-Authorization-Code-Redirect-Flow (`/admin/sso/login`,
  `/admin/sso/callback`) inkl. toter Helfer in `admin_auth.py`.
- Obsolete Runtime-`sso_*`-Settings (config.py), der „SSO (Microsoft Entra)"-
  Settings-Tab im Admin-UI und die `OIDC_*`-Env-Passthroughs in
  `docker-compose.yml` — SSO-Config laeuft jetzt komplett ueber `GRAPH_*`.

---

## [2.8.0] – 2026-06-19

Browser-Extensions als 5. Pakettyp: Admin laedt eine MV3-Extension-ZIP hoch,
Softshelf packt + signiert serverseitig eine CRX3, leitet die Extension-ID ab,
hostet update.xml + app.crx und verteilt per Enterprise-Force-Install-Policy
auf Chrome + Edge ueber den bestehenden Tactical-Pfad. Kein Chrome/kein Store
noetig, kein Agent-seitiger Client-Change.

### Added

- **Pakettyp `extension`** (Chrome/Edge, self-hosted). Neue packages-Spalten
  `ext_private_key` (RSA-Signing-Key pro Extension, stabil ueber Re-Uploads),
  `ext_id`, `ext_version`, `ext_managed_cfg`.
- **`proxy/crx.py`** — CRX3-Packer + Extension-ID-Ableitung in reinem Python
  (via `cryptography`, neue Abhaengigkeit). Manuelles Protobuf, RSA-PKCS1v15-
  SHA256-Signatur. Gegen Chromium-Ground-Truth verifiziert.
- **Upload** `POST /admin/api/upload-extension` — validiert MV3-Manifest,
  parst `managed_schema.json`, generiert/wiederverwendet den Signing-Key,
  packt die CRX, legt sie unter `data/ext/<ext_id>/` ab. Re-Upload erzwingt
  steigende Version. `PATCH /admin/api/packages/{name}/ext-config` setzt die
  Managed-Config (kein Repack noetig).
- **Hosting** (public, signiert): `GET /ext/{ext_id}/update.xml` (Omaha) +
  `GET /ext/{ext_id}/app.crx`. ext_id streng `^[a-p]{32}$`.
- **Deploy** via Tactical: setzt `ExtensionInstallForcelist` + die
  `3rdparty\extensions\<id>\policy`-Managed-Config fuer Chrome UND Edge;
  Uninstall entfernt beide. Reuse des Dispatch-/Callback-Pfads.
- **Admin-UI**: Add-Panel-Tab "Browser-Extension" (ZIP-Upload + Managed-Config),
  Type-Pill/Filter "extension".

### Caveats

- Nur Chromium (Chrome/Edge). Firefox braucht AMO-Signierung — nicht im
  Auto-Pfad.
- Self-hosted Force-Install greift auf managed/domain-joined Geraeten.
- `ext_private_key` ist die dauerhafte Identitaet der Extension — im
  data-dir-Backup einschliessen.


## [2.7.0] – 2026-06-10

Hardening-Release: Komplett-Review ueber Code, Logik, Security und Performance —
2 kritische, 8 hohe und 18 mittlere Findings behoben. Keine neuen Features,
dafuer deutlich robusteres State-Handling, dichtere Zugriffskontrolle und
spuerbar schnelleres Admin-UI.

### Fixed

- **Installation-Tracking** haengt am final berechneten Status statt am rohen
  success-Flag — fehlgeschlagene Installs registrierten sich vorher als
  "installiert" und blockierten Profile-Auto-Update/Compliance dauerhaft;
  False-Success-Uninstalls loeschten Tracking trotz vorhandener Software.
- **Offline-Queue**: der Queue-Tick deduplizierte gegen den soeben promoteten
  Eintrag selbst (409) — queued Aktionen endeten als error statt zu laufen.
- **Workflow-Zuverlaessigkeit**: taeglicher Stuck-Cleanup killt keine
  laufenden Workflow-Steps mehr (Reboot-Steps stehen designbedingt stundenlang
  auf running); choco-Auto-Retry setzt jetzt retry_scheduled; Retry-Zaehler
  inkrementiert per Compare-and-Swap (parallele Error-Callbacks beerdigten
  sonst den laufenden Retry); Delivery-Fehler werten sofort die
  on_failure-Policy aus statt bis zum Step-Timeout zu warten; Script-Steps
  transportieren User-Code Base64-codiert (Heredoc brach an `'@`-Zeilen).
- **Reboot-Verschieben** verschiebt jetzt wirklich: step_deadline_at wandert
  mit, max_deferrals wird serverseitig durchgesetzt.
- **Rollouts**: Phase-Dispatch nutzt dasselbe Outdated-Praedikat wie der
  Auto-Start (keine endlosen leeren Rollouts bei per-user-Installs mehr) und
  pinnt die eingefrorene target_version — alle Ringe bekommen dieselbe
  Version; harte Fehler erzeugen jetzt Fleet-Error-Banner, damit das
  Auto-Advance-Fehler-Gate sie sieht.
- **Versionsvergleich** in _is_package_satisfied via versions_equivalent statt
  String-Gleichheit (nightly Re-Install-Schleifen bei Locale-Suffixen).
- **Kiosk-Paritaet**: custom-Pakete respektieren run_as_user auch aus dem
  Tray, winget-Uninstall nutzt den hinterlegten Override, Agent-Detail-
  Uninstall behandelt msstore-IDs korrekt.
- **Admin-UI**: Stale-Response-Guards (Agent-Detail-Wechsel, Suchen, Filter),
  api()-Fehlerpfad las den Body doppelt (TypeError statt Toast bei
  502-HTML), Build-Poll uebersteht transiente Fehler, native confirm()
  durch Modals ersetzt, tote Funktionen entfernt.

### Security

- **Secrets nur fuer Admin-Browser-Sessions**: der Reveal-Endpoint und das
  Registration-Secret in der Hilfe waren ueber den pauschalen GET-Freibrief
  auch fuer viewer-Rollen und read-scope-API-Tokens lesbar — ein geleaktes
  Read-Token war damit voller Tactical-SYSTEM-Zugriff.
- **Machine-Token-Haertung**: health/reboot-now/defer pruefen jetzt Ban und
  token_version (gesperrte Geraete behielten sonst Teilzugriff); Rate-Limiter
  nimmt das letzte statt erste X-Forwarded-For-Element (Spoofing hebelte das
  Login-Brute-Force-Limit aus).
- **Client**: HKLM-Config-Key bekommt eine restriktive DACL (vorher konnte
  jeder lokale Prozess das MachineToken lesen); Prozess-Dialog escaped
  Server-Daten; Single-Instance-Mutex.
- **Builder-Auth**: POST /build und /selftest verlangen einen aus SECRET_KEY
  abgeleiteten Shared-Secret-Header — Docker-Netz-Isolation war vorher die
  einzige Huerde; fail-closed ohne Secret.
- **Deploy-Integritaet**: deploy_via_trmm.ps1 verifiziert die Setup-EXE per
  SHA256 (Parameter oder Proxy-API) bevor sie als SYSTEM laeuft, Download in
  zufaelliges Temp-Unterverzeichnis.

### Changed

- **Performance**: Distributions-Endpoint mit 4 Bulk-Queries statt hunderter
  Einzel-Connections; NOCASE-Indizes auf den Scan-State-Tabellen (vorher
  Full-Scans); winget-Catalog-Lookups mit Index-Fast-Path; Compliance-Tab
  parallelisiert (vorher sekundenlang seriell); MSIX-Extract und On-Demand-ZIP
  blockieren den Event-Loop nicht mehr; shared HTTP-Connection-Pools fuer
  Tactical (Proxy) und Proxy (Tray); PRAGMA synchronous=NORMAL.
- **Tray-Start** erscheint sofort: Branding-Icon und App-Name laden im
  Hintergrund nach; Paketfenster rendert die letzte bekannte Liste instant
  und aktualisiert im Hintergrund (stale-while-revalidate).


## [2.6.0] – 2026-05-27

Kiosk-Workflows: End-User koennen freigegebene Workflows aus dem Tray-Kiosk
starten — kein Admin-Eingriff noetig. Admin behaelt explizite Kontrolle ueber
Freigabe (Toggle pro Workflow) und Sichtbarkeit (Workflow muss dem Agent
zugewiesen sein).

### Added

- **Kiosk-Workflow-Freigabe** (`workflows.kiosk_enabled` + `kiosk_description`).
  Admin-UI: Checkbox "Im Kiosk anbieten" + optionale Textarea fuer Kiosk-
  spezifische Beschreibung. Badge "Kiosk" in der Workflow-Liste.
- **Public-API fuer Kiosk-Workflows** (`proxy/routes/workflows_kiosk.py`):
  `GET /api/v1/workflows` (Schnittmenge zugewiesen + freigegeben),
  `POST /api/v1/workflows/{id}/start` (Validate + Audit `kiosk:<user>`),
  `GET /api/v1/workflows/active-run` (Progress fuer Live-Polling).
  Rate-Limit-Bucket `workflow_kiosk_start` = 5/60s.
- **Tray-Tab "Aktionen"** (`client/ui/package_window.py`): Workflows als
  Cards mit Description-Preview + Step-Anzahl. Confirm-Modal zeigt
  Beschreibung + Step-Liste. Aktiver Run zeigt Progress-Bar + Step-Label
  via 5s-Polling. Reboot-Steps oeffnen weiterhin `reboot_dialog.py`.
- **Audit-Trail** (`workflow_runs.created_by`): NULL = system, `admin:<user>`
  = Admin-UI, `kiosk:<user>` = Tray.


## [2.5.0] – 2026-05-21

Admin-Einladungen per Link: Benutzer-Onboarding ohne manuelles Passwort-Setzen.

### Added

- **Admin-Einladungen** (`admin_invitations`-Tabelle + Endpoints
  `GET/POST /admin/api/invitations`, `POST /admin/api/invitations/{id}/revoke`,
  `DELETE /admin/api/invitations/{id}`). Admin erstellt Einladung mit Rolle
  (admin/operator/viewer), optionalem Hinweis-Text und Gueltigkeit (1/7/14/30
  Tage); Backend erzeugt einmal-gueltigen Token (`secrets.token_urlsafe(32)`)
  und Link `https://.../invite/{token}`.
- **Public-Annahme-Seite** (`templates/admin_invite.html`, Endpoint
  `GET /invite/{token}`): zeigt Einlader + Rolle + Hinweis, Form fuer
  Benutzername/Anzeigename/Passwort. `POST /invite/{token}` legt User mit
  der eingeladenen Rolle an, markiert Einladung atomar als angenommen
  (`UPDATE ... WHERE accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now`),
  loggt direkt ein (Session-Cookie) und redirected nach `/admin`.
- **Admin-UI: Sektion „Einladungen"** unter Benutzer-Tab. Liste mit
  Status-Pill (offen/angenommen/abgelaufen/widerrufen), Hinweis, Rolle,
  Erstellt-am+von, Laeuft-ab, Angenommen-am+von. Aktionen je Status:
  Link kopieren / Widerrufen (bei offen), Loeschen (bei nicht-offen).
  Erstellen-Modal + Link-Anzeige-Modal mit Copy-Button.

### Security

- **Rate-Limit** `/invite/*`: 10 Requests/min/IP gegen Token-Brute-Force.
- **Atomares Accept** mit Race-Protection: bei gleichzeitiger Annahme wird
  der zweite Accept abgewiesen und der eben erstellte Phantom-User wieder
  geloescht.

---

## [2.4.2] – 2026-05-20

ARP-Fallback fuer winget-Uninstalls: behebt False-Success bei NSIS-Uninstallern
unter SYSTEM (Firefox helper.exe), greift generisch fuer alle winget-uninstalls.

### Fixed

- **winget uninstall: ARP-Fallback fuer NSIS/MSI/Inno Uninstaller.** winget
  meldet bei NSIS-Uninstallern (z.B. Mozilla Firefox `helper.exe`) unter
  SYSTEM oft `success` ohne dass tatsaechlich deinstalliert wird — der
  vendor-default Silent-Switch wird nicht durchgereicht, `helper.exe`
  ohne Desktop-Session exitet mit 0 ohne Aktion. Nach dem winget-Lauf
  durchsucht der Dispatcher jetzt Add/Remove-Programs nach `DisplayName`;
  bleibt ein Eintrag uebrig, wird `UninstallString` (bzw.
  `QuietUninstallString` wenn vorhanden) geparst, Installer-Typ erkannt
  (`MsiExec /I|/X` â MSI, `unins\d+\.exe` â Inno,
  sonst NSIS) und mit korrektem Silent-Switch (`/quiet /norestart`,
  `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`, `/S`) direkt ausgefuehrt.
  Greift fuer alle winget-uninstalls, no-op wenn winget sauber durchkommt.
- **Admin-UI `winget-uninstall`-Endpoint** (`/admin/api/agents/{id}/winget-uninstall`)
  reicht `display_name` jetzt an `_build_winget_command` weiter â
  ohne diesen Fix lief der ARP-Fallback-Block nur beim Client-Uninstall,
  nicht bei Admin-Uninstall + Profil-Unassign-Uninstall.

---

## [2.4.1] – 2026-05-11

Phased-Rollout-Harden: target_version Frozen-on-Start, semver-aware Compare,
Per-Ring-Detail-UI, Race-Guard.

### Added

- **`rollouts.target_version`** (Schema-Migration): Ziel-Version wird beim
  Start des Rollouts eingefroren. Catalog-`latest_version` kann sich danach
  aendern — Historie zeigt trotzdem was damals rolled out wurde.
- **Helper `resolve_target_version(pkg)`** in `routes/admin.py` als Single
  Source of Truth fuer `version_pin > catalog-latest (winget) > current_version
  (custom/plugin) > Fleet-Max`. Genutzt von `staged-overview`,
  `list_package_agents`, `start_rollout`, `_rollout_auto_start_tick`.
- **Semver-aware Version-Compare** in `winget_catalog`:
  `versions_equivalent(a, b)` (`"1.2"` == `"1.2.0"`, locale-Suffix-tolerant),
  `is_outdated(installed, target)` (semver-lt), `latest_version(list)`
  (semver-max). Loest lexikographische Bugs wie `"1.10" > "1.9"` = False.
- **Per-Ring Agent-Detailansicht** im Rollouts-Tab: Agents pro Paket nach
  Ring 1/2/3 gruppiert mit Header + Counts, Status-Pill pro Agent
  (`✓ aktuell` / `outdated` / `⟳ läuft` / `⚠ Fehler` / `nicht installiert`),
  klickbarer Hostname springt zur Agent-Detailansicht. Details-Button auch
  bei `ready`/`done`/`idle`-Status (vorher nur `running`).
- **History-Versions-Badge**: Rollout-History zeigt `→ <version>` pro
  Eintrag. Bei `action='push_uninstall'` ausgeblendet.
- **`get_latest_action_per_agent(package_name)`**: Bulk-Query map
  `agent_id → letzter action_log-Eintrag` fuer Per-Agent-Status-Pill.
- **`ring`-Spalte** in `get_agents_with_winget_package`,
  `get_agents_with_choco_package`, `get_installations_for_package` Results
  fuer die Per-Ring-Detailansicht.

### Changed

- **Auto-Start ist ring-agnostic** (`_rollout_auto_start_tick`): startet
  Phase 1 sobald irgendwo im Fleet outdated Agents existieren — egal welcher
  Ring. Phase ist Zeit-Konzept, kein Agent-Konzept. Leere Phasen laufen
  no-op durch und werden vom Advance-Tick nach Wartezeit weitergeschaltet.
  Admin sieht Phasen-Fortschritt durchgehend im UI auch bei leeren Ringen.
- **Phase-3-Auto-Completion-Policy**: System-gestartete Rollouts
  (`created_by IS NULL`) werden auch ohne `pkg.auto_advance` zu `done`
  weitergeschaltet (Bookkeeping, kein neuer Dispatch) — sonst blockiert ein
  stuck Phase-3-Rollout fuer immer neue Versionen. Manuell gestartete
  Rollouts behalten Admin-Kontrolle und muessen explizit abgeschlossen
  werden.
- **`outdated`-Flag in `list_package_agents`** nutzt jetzt zusaetzlich zu
  `available_version` auch den semver-Vergleich gegen `target_version` —
  faengt Faelle ab wo per-agent winget-scan kein Update meldet
  (per-user-Install, scope-Filter) das Paket aber tatsaechlich alt ist.
- **`get_package_agents_version_split`** nutzt `versions_equivalent` statt
  `==` — Format-Drift `"1.2"` vs `"1.2.0"` wird korrekt als `on_target`
  gebucket.

### Fixed

- **Lexikographischer Versionsvergleich**: `max(avs)` und `installed != target`
  haben False-Positive-Outdated-Flags und falsche Targets produziert. Jetzt
  ueberall semver-aware. (siehe Added oben.)
- **Stuck-Phase-3-Rollouts blockieren neue Versionen**: Vor 2.4.1 ist ein
  Rollout mit `auto_advance=0` in Phase 3 active geblieben und hat alle
  zukuenftigen Auto-Start-Versuche fuer das Paket geblockt. Phase-3-
  Auto-Completion behebt das fuer system-gestartete Rollouts.
- **target_version-Resolution war 4x dupliziert** mit unterschiedlichen
  Branches (`custom` nur in `start_rollout`, `version_pin` nicht in
  staged-overview-Choco). Jetzt zentralisiert in `resolve_target_version`.

### Security

- **Partial UNIQUE Index `idx_rollouts_one_active`** auf
  `rollouts(package_name) WHERE status='active'` verhindert Race zwischen
  API-Start und Auto-Start-Tick. Neue Exception `database.ActiveRolloutExists`
  wird vom API-Endpoint als `409 Conflict` zurueckgegeben und vom Tick
  geskipped.

---

## [2.4.0] – 2026-05-06

Agent-Management-Modul: zentrale Sicht und Push-Update fuer Tray-Clients.

### Added — Agent-Management

- **Tray-Client-Telemetrie**: Tray-App sendet bei jedem Health-Poll
  `X-Softshelf-Client-Version`, `X-Softshelf-Os-Version` und
  `X-Softshelf-Tray-Uptime` als HTTP-Header. Server persistiert in
  `agents.client_version`, `client_version_at`, `os_version`,
  `tray_uptime_s`, `last_telemetry_at`.
- **Build-Source-of-Truth**: `build_log.is_current` (genau 1 Build
  als current markiert), `setup_sha` und `tray_sha` werden bei
  erfolgreichem Build automatisch berechnet und persistiert.
  `database.get_current_build()` ist die Quelle fuer
  „welche Tray-Version sollen Agents haben".
- **Version-Distribution-Banner** im Clients-Tab: zeigt
  `<aktuell> / <veraltet> / <unbekannt>` mit Soll-Version + Button
  „Alle veralteten updaten".
- **Filter-Chips Alle / Veraltet / Unbekannt** im Clients-Tab.
- **Bulk-Select + Update-Button** pro Agent + global.
- **`POST /admin/api/agents/{id}/update-client`**: Server schickt
  PowerShell via Tactical run_command — Setup.exe runterladen,
  sha256-verifizieren, silent installieren. Setup.exe ersetzt
  Tray-Files in-place.
- **`POST /admin/api/agents/bulk-update-client`** mit
  `only_outdated` und optional `agent_ids[]`. Wenn keine IDs:
  ganze Flotte (gefiltert nach `only_outdated`).
- **`GET /admin/api/clients/version-distribution`**: Aggregat-
  Endpoint fuer das Banner.
- **`GET /api/v1/client-version-check`**: Public-Endpoint
  (Tray-JWT) — liefert `{latest, setup_url, setup_sha,
  min_required, deferred_until}`. Foundation fuer spaeteren
  Self-Update-Loop, MVP nutzt nur Push.
- **Settings-Key `client_min_required_version`**: optionaler
  Force-Update-Floor. Wenn gesetzt + Tray-Version darunter,
  zeigt Tray einen Force-Modal (Phase 3, aktuell nicht
  implementiert; Endpoint liefert den Wert bereits).

### Changed

- `get_agents()` liefert jetzt zusaetzlich client_version,
  os_version, tray_uptime_s, last_telemetry_at.

---

## [2.3.0] – 2026-05-06

Plugin-Pakettyp, MS-Store-Support, Workflow-Übersicht-Redesign,
umfangreiche Hardening-Runde.

### Added — Plugin-Pakettyp

- **Generischer `plugin`-Pakettyp** (`packages.type='plugin'`) für
  Drop-in-DLL/PLGX-Plugins von Host-Anwendungen wie Notepad++ und
  KeePass 2. Admin lädt eine Plugin-Datei hoch (`.dll`, `.zip`,
  `.plgx` je nach Host), Backend baut host-spezifischen
  PowerShell-Wrapper, der die Datei in den richtigen Plugin-Ordner
  der Host-App kopiert.
- **`plugin_hosts.py` Registry** mit pro-Host PowerShell-Snippets
  für `resolve_root` / `install` / `uninstall` / `detect`. Erweiterung
  um neue Hosts (Foobar2000, IrfanView, …) = neuer Eintrag im Dict.
- **`packages.plugin_host`** + `packages.plugin_folder` Spalten,
  Migration idempotent.
- **`POST /admin/api/upload-plugin`** + **`GET /admin/api/plugin-hosts`**.
- **Plugin-Update-Detection via sha256**: neue
  `agent_installations.installed_sha`-Spalte. Bei Re-Upload eines
  Plugins (neuer Hash) gelten alle Agents mit altem Hash als
  outdated → Push-Update-Button im Edit-Panel.
- **Plugin-Auto-Process-Check**: NPP/KeePass laufende Prozesse
  werden vor Install detektiert (Soft-Error 9020), DLL-Lock
  vermeidet sich.
- **Soft-Error 9030**: Host-Anwendung fehlt → User-Toast „Notepad++
  ist nicht installiert. Bitte zuerst installieren."
- **NPP-Plugin-ZIP-Flatten**: ZIPs mit nested folder-structure
  (z.B. URLPlugin liefert `URLPlugin/URLPlugin.dll`) werden in
  Stage-Dir extrahiert, alle `.dll/.xml/.txt/.ini` flach in den
  Plugin-Ordner kopiert.

### Added — MS-Store (msstore) Support

- **MS-Store-IDs** (Pattern `^9[A-Z0-9]{11}$`, z.B. `9NEXAMPLE001`)
  werden automatisch erkannt und mit `--source msstore` statt
  `--source winget` installiert. Admin gibt ID + Display-Name +
  Publisher manuell ein (kein Catalog-Mirror).
- **Auto-`run_as_user=True`** für msstore-Pakete weil UWP/Appx
  fast immer per-user installiert.
- **Modal „MS-Store-App per ID hinzufuegen"** im Winget-Tab des
  Add-Panels.
- **Soft-Error-Patterns** für `you must accept the license
  agreements` und `no application is installed matching`.

### Changed — Admin-UI Reorganization

- **Add-Panel umstrukturiert**: 5 Tabs in 2 Gruppen — „Katalog"
  (Winget, Chocolatey) + „Hochladen" (EXE/MSI, Programm-Ordner,
  Plugin). Tabs nicht mehr in einer Reihe und gruppiert nach
  Modus.
- **Default-Mode beim Öffnen ist jetzt Winget** statt Chocolatey
  (Winget hat das größere Catalog).
- **Subtitle** erwähnt Plugin-Type.
- **Filter-Chip `plugin`** in Pakete-Tab, Verteilung-Tab,
  Add-Staged-Profile-Picker und Profile-Editor.
- **Workflow-Übersicht redesigned**: statt nichtssagendem
  „install → install → install" zeigt die Karte jetzt Counter
  („19 Steps · 18 Installs · 1 Reboot") und eine alphabetisch
  sortierte Step-Liste mit Type-Color-Dots (grün=install,
  rot=uninstall, amber=reboot, blau=script). Execution-Order
  bleibt im Editor unverändert.
- **3-State-Sichtbarkeit `hidden_in_kiosk`**: 0=sichtbar,
  1=nur-wenn-installiert (Admin-Dispatch-Use-Case),
  2=komplett-ausgeblendet. Dropdown im Edit-Panel statt
  binary Toggle.
- **Plugin-Pill** (grün) in der Pakete-Tabelle mit Host-Label +
  Plugin-Folder als Sub-Text.

### Fixed — Workflow-Engine

- **Workflow-Retry-Advance-Bug**: per-user-Retry und choco
  `.install`-Retry hingen früher nicht am `workflow_run_id` ihres
  Original-action_logs → Retry-Erfolg wurde dem Workflow nicht
  gemeldet, Run blieb auf `failed`. Retries hängen jetzt am
  gleichen run, und der erste Callback advanced den Workflow
  NICHT mehr wenn ein Retry gerade dispatched wurde.
- **Catch-Block-Bug im Bootstrap-Wrapper**: `$_sfSuccess -ne
  'skipped'` coerced den String zu Bool → `$true -ne $true` war
  immer `$false`, der Reset-Pfad lief NIE und Server bekam
  Erfolg gemeldet obwohl die Inner-Script-Aktion ge-throw't
  hatte. Fix: Cast nach `[string]$_sfSuccess` erzwungen.

### Fixed — UI

- **Off-Screen-Panel-Shadow-Leak**: 7 `.panel`-Elemente sind als
  `position:fixed` knapp jenseits Viewport (transform:
  `translateX(100%)`), ihre `box-shadow:-8px 0 32px` blutete aber
  rund 32 Pixel in den sichtbaren Viewport-Rand und sah aus wie
  ein dunkler Verlauf rechts der Scrollbar. Fix: Schatten nur
  noch an `.panel.open`.

### Security — Hardening

- **Magic-Byte-Validation beim Plugin-Upload** (`.zip`=`PK`,
  `.dll`=`MZ`, `.msi`=OLE, `.plgx`=`19 07 D9 65`). Spoofing der
  Datei-Endung wird beim ersten Chunk abgewiesen.
- **ZIP-Slip-Defense im Notepad++-Install**: vor `Expand-Archive`
  alle ZIP-Entries via `System.IO.Compression.ZipFile` validieren
  — reject bei `..\\`, absoluten Pfaden oder Drive-Letter-Prefix.
  PS 5.1 default-load das Assembly nicht — `Add-Type` mit
  Fallback auf Expand-Archive's eigene Sicherung.
- **PowerShell single-quote-Escape** für `host.label` + andere
  PS-string-Interpolationen. Kein bekanntes Exploit aktuell, aber
  Defense-in-Depth gegen zukünftige Hosts mit `'` im Label.
- **Explicit `cmd /c "exit 0"`** am Ende von Plugin-Install und
  -Uninstall, damit `$LASTEXITCODE` deterministisch ist.
- **Cleanup-on-Validation-Fail** beim Plugin-Upload: wenn
  `plugin_folder`-Regex nach Upload scheitert, wird die
  Orphan-Datei aus `uploads/` entfernt sofern niemand sonst den
  sha referenziert.

---

## [2.2.0] – 2026-04-25

Workflows + generische Version-Pinning. Größtes Feature: das
Workflow-System für mehrstufige Setup-Sequenzen.

### Added — Workflows

- **Workflows als wiederverwendbare Step-Sequenzen** auf
  Single-Agent-Basis. Schritte: `install`, `script`, `reboot`.
- **`workflow_engine.py`** State-Machine: `start_workflow`,
  `dispatch_current_step`, `advance` (aus receive_callback),
  `cancel`, `check_timeouts` (APScheduler), `recover_after_restart`.
- **Failure-Policies pro Step**: `abort` (Default), `skip`, `retry:N`.
- **Reboot-Step**: AtStartup-Task auf Agent + `shutdown /r`,
  Client zeigt RebootDialog (pywebview Countdown), User kann
  sofort neu starten oder per `force_after_hours` aufschieben.
- **Workflow-Editor** (Drag&Drop-Step-Editor) im Admin-UI,
  Sidebar-Gruppe „VERWALTUNG" (Profile, Workflows, Rollouts).
- **Agent-Detail-Workflow-Sektion**: Run starten, aktive Runs,
  Cancel, Run-Historie.
- **REST-Endpoints**: `GET/POST /admin/api/workflows`,
  `PATCH/DELETE /admin/api/workflows/{wid}`,
  `POST /admin/api/agents/{id}/start-workflow`,
  `GET /admin/api/agents/{id}/workflow-runs`,
  `DELETE /admin/api/workflow-runs/{run_id}`,
  `POST /api/v1/workflow/reboot-now/{run_id}`,
  `POST /api/v1/workflow/defer/{run_id}`.
- **APScheduler-Job `_workflow_timeout_check`** (jede Minute,
  prueft step_deadline_at).
- **Restart-Recovery**: `recover_after_restart` re-dispatcht
  laufende Runs nach Container-Restart (oder markiert sie als
  `timed_out`).
- **Unique-Constraint**: max. 1 aktiver Run pro Agent.

### Added — Generic Version Pinning

- **`packages.version_pin`** (TEXT NULL) ersetzt
  `packages.winget_version` — generisch für winget UND choco.
  Migration kopiert alte Werte rüber, alte Spalte bleibt für
  Backward-Compat aber wird nicht mehr befüllt.
- **`PATCH /admin/api/packages/{name}/version-pin`** —
  generischer Endpoint, alter `/winget/.../version-pin` als
  Legacy-Alias erhalten.
- **`GET /admin/api/packages/{name}/available-versions`** —
  Versions-Picker, winget aus lokalem Catalog, choco aus
  Fleet-Scan-Aggregat.
- **Version-Picker im Edit-Panel** mit Suche.

### Added — Process-Check (Pre-Install)

- **`packages.process_check`** TEXT — komma-separierte
  Prozessnamen die VOR Install-Dispatch geprüft werden.
- **Server-Side Check** in `_build_winget_command`
  (Soft-Error 9020 → SOFTSHELF_PROCESS_RUNNING marker).
- **Client-Side Check im Kiosk** (PackageApi.check_running_processes
  via `tasklist`), zeigt einen Modal „Bitte X schliessen" bevor
  der Install dispatched wird.
- **Whitelist-validierte `install_args`** für winget (z.B.
  `--skip-dependencies` für NoSpamProxy mit Office-Dependency).
- **Edit-Panel-Felder** für `process_check` und `install_args`.

### Changed — Errors-Tab

- **Filter, Bulk-Select, Acknowledge, Delete** für Fehler-Liste.
- Strukturierter Output bei Soft-Errors mit Severity-Mapping.

### Fixed

- Comprehensive Error-Handling-Review (C1-C8, I1-I20, M1-M10):
  Race-Conditions in Cooldown (asyncio.Lock), CSRF-Edge-Cases,
  Whitelist-Bypasses, Trusted-Proxies-Caching, mehr.

---

## [2.1.0] – 2026-04-22

Choco läuft jetzt durch denselben Dispatch-Pfad wie winget/custom.

### Changed — Choco-Dispatch-Vereinheitlichung

- **Choco wird nicht mehr** über Tactical's
  `/software/{id}/`-Endpoint installiert (fire-and-forget mit
  Null Output-Capture). Stattdessen via `_build_choco_command`
  + `_build_script_and_bootstrap` + `_deliver_command_bg`.
- **Soft-Error-Detection** für Choco im `receive_callback`:
  `is not installed`, `please also run the command`,
  `likely broken for foss users`, `404`-Patterns,
  Partial-Success-Detection.
- **Choco `.install`-Retry**: wenn Uninstall mit `is not
  installed` failt UND Paketname nicht auf `.install` endet,
  wird automatisch ein Retry mit `<pkg>.install` gestartet.

### Fixed

- **Office-Choco-Uninstall** entfernt jetzt wirklich (das
  `--skip-autouninstaller`-Flag verhinderte das).
- **Choco-Case-Insensitive-Whitelist-Lookup** (war
  CamelCase-vs-lowercase-Mismatch).

---

## [2.0.3] – 2026-04-24

Unified Delivery: alle Pakettypen (winget/choco/custom) laufen
jetzt durch denselben fire-and-forget Bootstrap + Callback Pattern.
Größter Architektur-Cleanup seit Choco-Dispatch-Trennung.

### Changed — Unified Dispatch

- **`_deliver_command_bg`** als zentraler Dispatch-Helper.
  Pre-Flight (Agent-Status) → Bootstrap (60s Tactical-Timeout) →
  return. Result kommt asynchron via Callback.
- **`_build_script_and_bootstrap`**: speichert PS-Script als
  Datei (HTTP-Pull durch Agent), liefert Bootstrap-Command
  (~250 Bytes) zurück. Eliminiert NATS-Timeout-Issues bei
  langen Installs.
- **`POST /api/v1/callback/{job_id}`** + **`GET /api/v1/script/{job_id}`**
  endpoints. job_id (256 bit random) ist die Auth.
- **`action_log`-Tabelle** trackt pending → running →
  success/error/skipped statt eigener install_log/uninstall_log.

---

## [2.0.0] – 2026-04-16

Großer Sprung seit 1.6.0. Repositioning von „Self-Service-Portal" zu einer
vollwertigen **Windows-Software-Verteilungs-Plattform** auf Tactical-RMM-Basis.
Self-Service ist jetzt nur einer von vier Deployment-Wegen — neben
Profil-Anwendung, Phased Rollouts und Compliance-Enforcement.

### Added — Profile-System

- **Profile** als benannte Paket-Sets. Ein Profil bündelt 1–N Pakete,
  wird einem Client (oder mehreren) zugewiesen und propagiert Änderungen
  automatisch: neues Paket im Profil → alle bereits zugewiesenen Clients
  bekommen es. Client entfernen → optional gleichzeitig deinstallieren.
- **Version-Pinning pro Profil-Paket** (`profile_packages.version_pin`).
- **Auto-Update-Flag pro Profil.** Nächtlicher Scheduler-Lauf (03:00 UTC)
  aktualisiert alle Profil-Pakete auf allen zugewiesenen Clients.
- **Profile-Tab** in der Admin-UI, Counter-First-Darstellung der
  zugewiesenen Clients (Ring-Split-Chips, skaliert auf 200+ Clients
  per Modal mit Ring-Filter + Suche).
- **Agent-Detail: Profile-Pills** mit Schnellzuweisung und Entfernen.

### Added — Phased Rollouts (Mode M + Mode A)

- **Ring-basiertes Rollout-System.** Drei Ringe (Default-Labels
  Canary / Pilot / Produktion, pro Umgebung editierbar). Neue Agents
  landen in Ring 3 (Produktion).
- **State-Machine** mit `rollouts`-Tabelle, `current_phase`, `status`,
  `phase_history`. Endpoints: `POST /packages/{name}/rollouts` (Start),
  `POST /rollouts/{id}/advance`, `POST /rollouts/{id}/cancel`.
- **Mode M (manuell)**: Admin klickt „Weiter" zwischen Phasen.
- **Mode A (kontinuierlich)**: `packages.auto_advance` kombiniert mit
  `staged_rollout` → System startet Rollouts automatisch wenn Updates
  verfügbar werden, phased durch die Ringe, startet bei jeder neuen
  Version neu. `_rollout_auto_start_tick` läuft alle 15 Min.
- **Per-Paket `auto_advance`-Toggle** (⚡-Icon in Pakete-Zeile).
- **Pause-auto-Button** in aktiven Mode-A-Rollouts.
- **Auto-Off beim Cancel** verhindert Neustart durch Auto-Start-Tick.
- **Per-Transition-Wartezeiten**: `rollout_auto_advance_hours_1_to_2`
  (Default 24h) und `_2_to_3` (Default 168h = 7d) separat.
- **Rollouts-Tab**: eine Liste, Zeilen-Höhe richtet sich nach Status
  (running / ready / done / idle / auto-armed). Version-Diff-Hero,
  3-Dot-Phase-Timeline mit Ring-Labels, per-Paket Rollout-Historie im
  Expand-Panel.
- **Dynamische Ring-Labels** überall in der UI.
- **Kiosk Phased-Rollout-Gate**: Update-Button **nur** wenn
  `agent.ring ≤ rollout.current_phase`. Updates erscheinen erst wenn der
  eigene Ring dran ist.
- **`packages.staged_rollout`-Flag.** ▶-Icon pro Paket. Phased-Pakete
  zwingen Ring-Auswahl beim Dispatch.

### Added — Monitoring & Incidents

- **Home-Dashboard** (`Übersicht`-Tab) mit KPI-Cards:
  Clients online/heute-aktiv, Pakete-Count, Updates verfügbar
  (flotten-weit), Fehler letzte 7 Tage, Installationen heute. Plus
  Panels: Offene Fehler, Meiste-outdated-Pakete, Letzte Installationen.
- **Fehler-Tab** flotten-weit mit Erneut + Bestätigen pro Fehler,
  „Alle bestätigen"-Bulk, „Bestätigte anzeigen"-Toggle. Bestätigen-Button
  auch im Agent-Detail-Banner.
- **Update-Banner im Agent-Detail** zeigt die Paket-Liste
  („9 Updates: Firefox, 7-Zip, …").
- **`agent_scan_meta.last_action_error_acked_at`** für ack-ohne-löschen.

### Added — Compliance & Policy

- **`packages.required`-Flag** → `Compliance`-Tab zeigt Required-Pakete
  mit Abdeckung pro Agent. „Alles nachinstallieren" triggert Install
  auf allen noch nicht-compliant Clients.
- **`packages.hidden_in_kiosk`-Flag.** Paket erscheint im Kiosk NUR
  wenn bereits installiert. Use-case: Admin-only Remote-Deploy-Software.

### Added — Wartungsfenster

- `scheduled_jobs`-Tabelle + APScheduler-Minuten-Tick. Unterstützte
  Aktionen: push_update, update_all, bulk_distribution, compliance_fix.
- **Geplant-Tab** mit „+ Neuer Job" Modal.

### Added — Admin-Tooling

- **Admin-Assign-Picker**: `[+ Agent zuweisen]`-Button im Paket-
  Installations-Panel. Hostname-Filter, Ring-Badge, 1-Klick-Install
  pro Agent.
- **Bulk-Import** für winget-IDs (Paste-Textarea, Catalog-Lookup,
  Skipping bereits-whitelisted Pakete).
- **Version-Pin UI** für winget-Pakete.
- **Notes-Feld** pro Paket (📝-Icon, Modal mit Textarea).

### Added — RBAC

- Drei Rollen: `admin` (alles), `operator` (Dispatch + Fehler bestätigen,
  kein Edit), `viewer` (read-only).
- `admin_users.role`-Spalte, Rollen-Dropdown im Benutzer-Panel,
  Role-Badge in Benutzer-Tab und User-Menu-Header.
- Zentraler `_require_admin`-Gate mit path+method-basierter Policy,
  `_ADMIN_ONLY_EXCEPTIONS`-Suffix-Liste für Dispatch-Endpoints.

### Added — UX

- **Sidebar-Navigation** (220px links) mit Gruppen: Software / Flotte /
  Operations / System. Ersetzt horizontale Tab-Bar.
- **Dark-Mode** via `data-theme`-Attribute. Toggle im Header,
  localStorage-persistiert, FOUC-safe inline-Init-Script.
- **Cmd+K / ⌘K Quick-Jump** — Suchmodal mit Tab/Paket/Agent/Profil-
  Treffern.
- **URL-Hash-Tab-Persistenz** — Reload/Back landet auf dem richtigen Tab.
- **CSV-Export** in allen sechs Tabellen-Tabs, Excel-kompatibel mit BOM.
- **Verteilung-Tabelle** statt Cards, skaliert auf 2000+ Pakete:
  Server-side Filter/Sort/Pagination, Row-Klick öffnet Slide-Over mit
  Agent-Details, Multiselect + Bulk-Aktionen.
- **Pakete-Tab als Tabelle** mit Type-Pills (monochrom + farbiger Dot:
  winget=amber, choco=blau, custom=violett).
- **Admin-Hilfe** komplett neu geschrieben (2-spaltiges TOC,
  2.0-Konzepte, Troubleshooting).

### Added — Winget Scope-Fallback & Choco-Ghost-Repair

- **`packages.winget_scope`** (auto|machine|user). Bei `auto` + Exit
  `-1978335216` (NO_APPLICABLE_INSTALLER): automatischer Retry ohne
  `--scope machine` im User-Kontext via `run_as_user=True`. Löst
  LastPass, Bitwarden, 1Password-via-Store etc.
- **Choco-Ghost-Repair.** `choco uninstall` mit `--force` +
  `--skip-autouninstaller` repariert Pakete deren `lib/`-Ordner
  vorhanden ist aber App weg.
- **Layer 1 Winget**: „no newer package versions are available" wird
  nicht mehr als Fehler gewertet.
- `agent_installations` wird auch bei winget-Success beschrieben.

### Changed — Ring-Semantik

- **Default ist jetzt Ring 3 (Produktion)** statt Ring 0. Legacy
  `ring=0`-Agents werden bei Migration auf `ring=3` gesetzt.
- `stage=prod` heißt `ring==3`, `stage=rings` heißt `ring IN (1,2)`.

### Changed — Rate-Limit-Buckets getrennt

- `/admin/login` (10/min) separiert von `/admin/api/*` (600/min) —
  SPA-parallele-Calls machen nicht mehr `429`-Probleme.

### Changed — Durchgehend deutsch

- Admin-UI + Hilfe durchgehend auf deutsche Terminologie: Ringe (statt
  Rings), Wartungsfenster (Maintenance-Windows), ausgelöst (dispatched),
  Flotten-* (Fleet-*), Erneut (Retry), Phased markieren (Staged markieren),
  nächtlich (nightly), Klick (Click).

### Security

- **Race-Condition `advance_rollout`:** Compare-and-swap-Guard
  (`WHERE id=? AND current_phase=?`). Endpoint gibt `409` bei Conflict
  zurück.
- **Ring-Mutation-Endpoint admin-only** — verhindert dass Operator
  Phased-Rollout-Targeting manipuliert.
- **Phased-Rollout-Gate im Kiosk-API** leakt keine Target-Versions an
  zu früh-gewählte Agents.
- **`/admin/api/scheduled` admin-only.** Operator kann keine
  Wartungsfenster mehr anlegen/löschen.
- **Scheduled-Job Input-Caps:** `package_names` max 500, `package_name`
  max 200 chars, `stage`/`action` Whitelist-Validierung.
- **CSV-Export defensive.** `Array.isArray(r?.entries) ? ... : []`
  statt fragile `||`-Kette.

### Removed

- Globaler `rollout_auto_advance_enabled` Setting entfernt — per-Paket-
  Flag ersetzt das vollständig.

### Notes für Upgrade

- **Einmalige Migration**: Agents mit `ring=0` werden automatisch auf
  `ring=3` gesetzt beim ersten Start.
- **Bestehende Rollouts bleiben aktiv**. `auto_advance`-Flag ist 0 per
  Default — alte Rollouts laufen in Mode M weiter bis Admin umschaltet.

---

## [1.6.0] – 2026-04-15

Tray-Visibility, Installer, Branding.

### Added

- **Session-aware Launch.** Installer erzeugt Task-Scheduler-Task mit
  `Principal=active user` + `WorkingDirectory=$env:SystemRoot`. Damit
  kann Tactical (SYSTEM) den Tray-Client in User-Session starten.
- **Apps-&-Features-Integration.** Uninstall-Key in
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Softshelf`.
  Self-Relaunch beim Uninstall.
- **Editierbarer Publisher** (Settings → Publisher). Wird ins Apps-&-
  Features eingebacken.
- **Icon-Upload** (Settings → Icon). Pillow multi-resolution ICO-
  Konvertierung mit DecompressionBombError-Schutz, Bake beim Build.

---

## [1.5.0] – 2026-03-XX

Drei-Pipelines-Unification.

### Changed

- Choco läuft jetzt durch dasselbe `run_command` + Output-Capture +
  Soft-Error-Detection wie winget. Fire-and-forget `/software/{id}/`
  Tactical-Endpoint entfällt — Fehler werden sichtbar.
- `agent_scan_meta.last_action_error` für alle drei Typen.
- Per-Agent choco-Inventur (`choco_scanner.py` + `agent_choco_state`),
  parallel zu winget.

### Added

- Nightly choco-Scan (02:15).

---

## [1.4.0] – 2026-02-XX

Winget-Support.

### Added

- Lokaler Microsoft-winget-Catalog-Mirror (täglicher Download
  `cdn.winget.microsoft.com/cache/source.msix`, SQLite-Index,
  semver-aware Search).
- Nightly Per-Agent winget-Inventur via Tactical `winget export` +
  `winget upgrade`.
- `agent_winget_state`-Tabelle.
- Winget-Discovery und -Aktivierungs-Flow im Admin-UI.
- `winget.exe`-Resolver für SYSTEM-Kontext (per-user Shim nicht im PATH).
- APScheduler mit drei Jobs.
- **Agent-Detail-Page** (Vollbild statt Slide-in) mit zusammengeführter
  Software-Liste (Tactical + winget_state, dedupt mit Token-Score).
- Winget-Enrichment-Job (Tactical-Software-Scan ↔ Catalog-Matching).

---

## [1.3.0] – 2025-12-XX

Versionierung + Distribution-Tab.

### Added

- Custom-Paket-Versionierung (`package_versions`) + Agent-Installations-
  Tracking + Push-Update.
- Programm-Ordner-Upload (multi-file → server-side ZIP) mit Entry-Point.
- Verteilung-Tab mit per-Agent Update-/Entfernen-Aktionen.
- Storage-Indicator im Upload-Panel.
- Tray-Health-Monitor (Offline-Notification, rotes Icon).
- „Update verfügbar"-Badge + Updaten-Button im Kiosk.
- Agent-Lifecycle im Admin-UI (Revoke / Löschen / Sperren).

### Security

- Security-Review-Fixes (CRIT+HIGH+MEDIUM): build.sh-Injection,
  PRAGMA foreign_keys, delete_version TOCTOU, XSS via jsStr()-Refactor,
  SSO email_verified-Check, Session-Secure-Flag, Rate-Limit-Trust,
  Field-Validators, Exception-Leak-Fixes.

---

## Ältere Versionen

Siehe Git-History. v1.0-v1.2 waren interne MVP-Iterationen ohne
publizierten Changelog.
