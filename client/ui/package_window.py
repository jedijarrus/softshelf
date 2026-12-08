"""
Software Center - pywebview HTML/CSS/JS implementation.

Design: Hybrid List + Tabs (Option C from brainstorm).
All HTML/CSS/JS embedded as Python string. No external files.
"""
import json
import logging
import os
import threading
from html import escape as _h

import webview

from api_client import KioskApiClient, Package
from _version import __version__
import diag

logger = logging.getLogger("softshelf.window")


# ──────────────────────────────────────────────────────────── HTML Template ────

_HTML = """<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{app_name}</title>
<style>
*, *::before, *::after {{
  box-sizing: border-box;
  margin: 0;
  padding: 0;
}}

:root {{
  --bg: #ffffff;
  --bg-soft: #fafafa;
  --bg-hover: #f4f4f5;
  --border: #e4e4e7;
  --border-s: #d4d4d8;
  --fg: #18181b;
  --fg-2: #27272a;
  --fg-3: #52525b;
  --fg-4: #71717a;
  --fg-5: #a1a1aa;
  --green: #16a34a;
  --green-bg: #f0fdf4;
  --green-border: #bbf7d0;
  --red: #dc2626;
  --red-bg: #fef2f2;
  --red-border: #fecaca;
  --amber: #ca8a04;
  --amber-bg: #fefce8;
  --amber-border: #fde68a;
  --radius: 8px;
  --radius-sm: 6px;
  --transition: 150ms cubic-bezier(0.4, 0, 0.2, 1);
}}

html, body {{
  height: 100%;
  font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
  font-size: 13px;
  color: var(--fg);
  background: var(--bg);
  -webkit-font-smoothing: antialiased;
  overflow: hidden;
  user-select: none;
}}

/* ─── Layout ─── */
.app {{
  display: flex;
  flex-direction: column;
  height: 100vh;
}}

/* ─── Offline Banner ─── */
.offline-banner {{
  background: var(--red);
  color: white;
  text-align: center;
  padding: 6px 16px;
  font-size: 12px;
  font-weight: 500;
  letter-spacing: 0.01em;
  display: none;
  animation: slideDown 200ms ease-out;
}}
.offline-banner.visible {{
  display: block;
}}
@keyframes slideDown {{
  from {{ transform: translateY(-100%); opacity: 0; }}
  to {{ transform: translateY(0); opacity: 1; }}
}}

/* ─── Header ─── */
.header {{
  padding: 8px 12px 0;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}}
.footer-status {{
  display: flex;
  align-items: center;
  gap: 6px;
}}
.status-dot {{
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--green);
  animation: pulse 2s infinite;
}}
.status-dot.offline {{
  background: var(--red);
  animation: none;
}}
@keyframes pulse {{
  0%, 100% {{ opacity: 1; }}
  50% {{ opacity: 0.5; }}
}}
.status-text {{
  font-size: 11px;
  color: var(--fg-5);
}}

/* ─── Tabs ─── */
.tabs {{
  display: flex;
  gap: 0;
  margin-bottom: -1px;          /* aktiver Unterstrich liegt auf der Header-Linie */
  overflow-x: auto;             /* bei schmalem Fenster scrollen statt abschneiden */
  scrollbar-width: none;
}}
.tabs::-webkit-scrollbar {{ display: none; }}
.tab {{
  padding: 10px 11px;
  font-size: 12px;
  color: var(--fg-4);
  cursor: pointer;
  border-bottom: 2px solid transparent;
  transition: color var(--transition), border-color var(--transition);
  font-weight: 500;
  white-space: nowrap;
}}
.tab:hover {{
  color: var(--fg-3);
}}
.tab.active {{
  color: var(--fg);
  font-weight: 600;
  border-bottom-color: var(--fg);
}}
.tab-badge {{
  display: inline-block;
  background: var(--amber-bg);
  color: var(--amber);
  padding: 1px 6px;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 600;
  margin-left: 4px;
  border: 1px solid var(--amber-border);
}}
.tab-badge.error {{
  background: var(--red-bg);
  color: var(--red);
  border-color: var(--red-border);
}}

/* ─── Search ─── */
.search-bar {{
  padding: 12px 20px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}}
.search-input {{
  width: 100%;
  padding: 8px 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  font-size: 12px;
  color: var(--fg);
  background: var(--bg-soft);
  outline: none;
  transition: border-color var(--transition), box-shadow var(--transition);
}}
.search-input:focus {{
  border-color: var(--fg-5);
  box-shadow: 0 0 0 3px rgba(161, 161, 170, 0.1);
}}
.search-input::placeholder {{
  color: var(--fg-5);
}}

/* ─── Content ─── */
.content {{
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 8px 20px 20px;
}}
.content::-webkit-scrollbar {{
  width: 8px;
}}
.content::-webkit-scrollbar-track {{
  background: transparent;
}}
.content::-webkit-scrollbar-thumb {{
  background: var(--border);
  border-radius: 4px;
}}
.content::-webkit-scrollbar-thumb:hover {{
  background: var(--border-s);
}}

/* ─── Category Header ─── */
.cat-header {{
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 16px 0 8px;
}}
.cat-header:first-child {{
  padding-top: 8px;
}}
.cat-name {{
  font-size: 11px;
  font-weight: 600;
  color: var(--fg-5);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}}
.cat-count {{
  font-size: 10px;
  color: var(--fg-5);
  background: var(--bg-hover);
  padding: 1px 6px;
  border-radius: 3px;
}}

/* ─── Package Row ─── */
.pkg-row {{
  display: flex;
  align-items: center;
  padding: 10px 12px;
  border-radius: var(--radius);
  gap: 12px;
  cursor: default;
  transition: background var(--transition);
}}
.pkg-row:hover {{
  background: var(--bg-hover);
}}
.pkg-row.update-row {{
  background: var(--amber-bg);
  border: 1px solid var(--amber-border);
  margin: 2px 0;
}}
.pkg-row.update-row:hover {{
  background: #fef9c3;
}}

/* ─── Avatar ─── */
.pkg-avatar {{
  width: 32px;
  height: 32px;
  border-radius: 7px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 12px;
  font-weight: 700;
  flex-shrink: 0;
  background: var(--bg-hover);
  border: 1px solid var(--border);
  color: var(--fg-3);
  transition: transform var(--transition);
}}
.pkg-row:hover .pkg-avatar {{
  transform: scale(1.05);
}}
.pkg-row.update-row .pkg-avatar {{
  background: #fef9c3;
  border-color: var(--amber-border);
  color: #854d0e;
}}
.pkg-row.installed .pkg-avatar {{
  background: var(--green-bg);
  border-color: var(--green-border);
  color: var(--green);
}}

/* ─── Package Info ─── */
.pkg-info {{
  flex: 1;
  min-width: 0;
}}
.pkg-name {{
  font-size: 13px;
  font-weight: 500;
  color: var(--fg);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}}
.pkg-meta {{
  font-size: 11px;
  color: var(--fg-5);
  margin-top: 1px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}}
.pkg-meta .update-label {{
  color: var(--amber);
  font-weight: 600;
}}

/* ─── Action Button ─── */
.pkg-action {{
  flex-shrink: 0;
}}
.btn {{
  padding: 5px 14px;
  font-size: 11px;
  font-weight: 500;
  border: none;
  border-radius: var(--radius-sm);
  cursor: pointer;
  transition: all var(--transition);
  white-space: nowrap;
  outline: none;
}}
.btn-install {{
  background: var(--fg);
  color: white;
  font-weight: 600;
}}
.btn-install:hover {{
  background: var(--fg-2);
  transform: translateY(-1px);
  box-shadow: 0 2px 8px rgba(24, 24, 27, 0.15);
}}
.btn-install:active {{
  transform: translateY(0);
  box-shadow: none;
}}
.btn-update {{
  background: var(--fg);
  color: white;
  font-weight: 600;
}}
.btn-update:hover {{
  background: var(--fg-2);
  transform: translateY(-1px);
  box-shadow: 0 2px 8px rgba(24, 24, 27, 0.15);
}}
.btn-installed {{
  background: transparent;
  color: var(--green);
  font-size: 11px;
  font-weight: 500;
  cursor: default;
  padding: 5px 10px;
}}
.btn-uninstall {{
  background: var(--red-bg);
  color: var(--red);
  border: 1px solid var(--red-border);
  font-weight: 600;
}}
.btn-uninstall:hover {{
  background: var(--red);
  color: white;
  border-color: var(--red);
}}
/* dezenter ghost-Button neben dem Update-Button damit der User trotz
   verfuegbarem Update auch deinstallieren kann (ohne erst zu updaten) */
.btn-uninstall-ghost {{
  background: transparent;
  color: var(--fg-3);
  border: 1px solid var(--border);
  font-size: 11px;
  font-weight: 500;
  padding: 5px 9px;
  margin-left: 6px;
}}
.btn-uninstall-ghost:hover {{
  background: var(--red-bg);
  color: var(--red);
  border-color: var(--red-border);
}}
.pkg-meta .op-label {{
  color: var(--fg-3);
  font-weight: 600;
}}
.btn-queued {{
  background: transparent;
  color: var(--fg-4);
  border: 1px solid var(--border);
  cursor: default;
  padding: 5px 10px;
}}
.btn-queue-cancel {{
  background: transparent;
  color: var(--fg-3);
  border: 1px solid var(--border);
  padding: 5px 10px;
}}
.btn-queue-cancel:hover {{
  background: var(--red-bg);
  color: var(--red);
  border-color: var(--red-border);
}}
.btn-busy {{
  background: var(--bg-hover);
  color: var(--fg-5);
  cursor: wait;
  pointer-events: none;
}}

/* ─── Loading ─── */
.loading {{
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 80px 20px;
  gap: 16px;
}}
.spinner {{
  width: 28px;
  height: 28px;
  border: 2.5px solid var(--border);
  border-top-color: var(--fg);
  border-radius: 50%;
  animation: spin 0.7s linear infinite;
}}
@keyframes spin {{
  to {{ transform: rotate(360deg); }}
}}
.loading-text {{
  font-size: 12px;
  color: var(--fg-5);
}}

/* ─── Empty State ─── */
.empty-state {{
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 60px 20px;
  gap: 12px;
}}
.empty-icon {{
  width: 44px;
  height: 44px;
  background: var(--bg-soft);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 18px;
  font-weight: 600;
  color: var(--fg-4);
}}
.empty-title {{
  font-size: 13px;
  font-weight: 600;
  color: var(--fg);
}}
.empty-detail {{
  font-size: 12px;
  color: var(--fg-4);
  text-align: center;
  max-width: 300px;
  line-height: 1.5;
}}

/* ─── Error State ─── */
.error-state {{
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 60px 20px;
  gap: 12px;
}}
.error-icon {{
  width: 44px;
  height: 44px;
  background: var(--red-bg);
  border: 1px solid var(--red-border);
  border-radius: var(--radius);
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 18px;
  font-weight: 700;
  color: var(--red);
}}
.error-title {{
  font-size: 13px;
  font-weight: 600;
  color: var(--fg);
}}
.error-detail {{
  font-size: 12px;
  color: var(--fg-4);
  text-align: center;
  max-width: 300px;
  line-height: 1.5;
}}
.btn-retry {{
  margin-top: 8px;
  padding: 7px 16px;
  font-size: 12px;
  font-weight: 500;
  background: var(--bg);
  color: var(--fg-2);
  border: 1px solid var(--border-s);
  border-radius: var(--radius-sm);
  cursor: pointer;
  transition: all var(--transition);
}}
.btn-retry:hover {{
  background: var(--bg-soft);
  border-color: var(--fg-5);
}}

/* ─── Toast ─── */
.toast {{
  position: fixed;
  bottom: 60px;
  left: 50%;
  transform: translateX(-50%) translateY(20px);
  padding: 10px 18px;
  border-radius: 8px;
  font-size: 12px;
  font-weight: 500;
  color: white;
  z-index: 1000;
  opacity: 0;
  transition: opacity 200ms ease, transform 200ms ease;
  pointer-events: none;
  max-width: 340px;
  text-align: center;
}}
.toast.visible {{
  opacity: 1;
  transform: translateX(-50%) translateY(0);
}}
.toast.success {{
  background: var(--fg);
}}
.toast.error {{
  background: var(--red);
}}

/* ─── Footer ─── */
.footer {{
  padding: 10px 20px;
  border-top: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
}}
.footer-left {{
  display: flex;
  align-items: center;
  gap: 12px;
}}
.footer-count {{
  font-size: 11px;
  color: var(--fg-4);
}}
.btn-refresh {{
  padding: 5px 12px;
  font-size: 11px;
  font-weight: 500;
  background: var(--bg);
  color: var(--fg-3);
  border: 1px solid var(--border-s);
  border-radius: var(--radius-sm);
  cursor: pointer;
  transition: all var(--transition);
}}
.btn-refresh:hover {{
  background: var(--bg-soft);
  border-color: var(--fg-5);
}}
.btn-refresh:active {{
  background: var(--bg-hover);
}}
.footer-version {{
  font-size: 10px;
  color: var(--fg-5);
}}

/* ─── Token-Revoked Full-Screen Overlay (401-Handler) ─── */
.revoked-overlay {{
  position: fixed;
  inset: 0;
  background: var(--bg);
  display: none;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 32px;
  z-index: 9999;
}}
.revoked-overlay.visible {{ display: flex; }}
.revoked-icon {{
  width: 56px;
  height: 56px;
  border-radius: 14px;
  background: var(--red-bg);
  border: 1px solid var(--red-border);
  display: flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 18px;
  color: var(--red);
  font-size: 26px;
  font-weight: 600;
}}
.revoked-title {{
  font-size: 18px;
  font-weight: 600;
  color: var(--fg);
  margin-bottom: 8px;
}}
.revoked-msg {{
  font-size: 13px;
  color: var(--fg-3);
  max-width: 460px;
  line-height: 1.5;
  margin-bottom: 22px;
}}
.revoked-btn {{
  background: var(--fg);
  color: white;
  border: none;
  padding: 10px 22px;
  border-radius: var(--radius-sm);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
}}
.revoked-btn:hover {{ background: var(--fg-2); }}
.revoked-hint {{
  margin-top: 16px;
  font-size: 11px;
  color: var(--fg-5);
}}
.proc-modal-overlay {{
  position: fixed; inset: 0;
  background: rgba(9,9,11,.5);
  display: flex; align-items: center; justify-content: center;
  z-index: 9999;
  animation: proc-fade .15s ease-out;
}}
@keyframes proc-fade {{ from {{ opacity: 0; }} to {{ opacity: 1; }} }}
.proc-modal {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 28px 32px 24px;
  width: 90%;
  max-width: 420px;
  box-shadow: 0 20px 60px rgba(0,0,0,.25);
}}
.proc-modal-icon {{
  width: 48px; height: 48px;
  border-radius: 50%;
  background: var(--amber-bg);
  color: var(--amber);
  display: flex; align-items: center; justify-content: center;
  font-size: 24px; font-weight: 700;
  margin-bottom: 16px;
}}
.proc-modal-title {{
  font-size: 18px; font-weight: 600;
  color: var(--fg);
  margin-bottom: 12px;
}}
.proc-modal-body {{
  font-size: 14px;
  color: var(--fg-3);
  line-height: 1.5;
}}
.proc-modal-body ul {{
  margin: 10px 0 0 0;
  padding: 0;
  list-style: none;
}}
.proc-modal-body li {{
  padding: 4px 0;
  font-size: 13px;
}}
.proc-modal-body code {{
  background: var(--bg-soft);
  padding: 2px 6px;
  border-radius: 4px;
  font-family: ui-monospace, monospace;
  font-size: 12px;
  color: var(--fg-2);
}}
.proc-modal-actions {{
  display: flex; gap: 10px;
  justify-content: flex-end;
  margin-top: 22px;
}}
.proc-btn {{
  padding: 9px 18px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--bg-card);
  color: var(--fg-2);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  font-family: inherit;
}}
.proc-btn:hover {{ background: var(--bg-hover); }}
.proc-btn-retry {{
  background: var(--fg);
  color: white;
  border-color: var(--fg);
}}
.proc-btn-retry:hover {{ background: var(--fg-2); }}

/* ─── Verlauf ─── */
.hist-row {{
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 10px 12px;
  margin-bottom: 8px;
  background: var(--bg);
}}
.hist-row.error {{ border-color: var(--red-border); background: var(--red-bg); }}
.hist-head {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
.hist-name {{ font-size: 13px; font-weight: 600; color: var(--fg); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.hist-pill {{ flex-shrink: 0; font-size: 10px; font-weight: 600; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--border); color: var(--fg-3); background: var(--bg); }}
.hist-pill.success {{ color: var(--green); border-color: var(--green-border); background: var(--green-bg); }}
.hist-pill.error {{ color: var(--red); border-color: var(--red-border); background: var(--bg); }}
.hist-meta {{ font-size: 11px; color: var(--fg-4); margin-top: 3px; }}
.hist-reason {{ font-size: 12px; color: var(--fg-3); margin-top: 6px; line-height: 1.4; }}
.hist-row.error .hist-reason {{ color: var(--red); }}
.hist-detail-toggle {{ font-size: 11px; color: var(--fg-4); margin-top: 4px; cursor: pointer; text-decoration: underline; }}
.hist-detail {{ display: none; font-family: ui-monospace, Consolas, monospace; font-size: 10.5px; color: var(--fg-3); white-space: pre-wrap; word-break: break-word; margin-top: 6px; padding: 8px; background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius-sm); }}
.hist-detail.open {{ display: block; }}

/* ─── Mitteilungen (v2.10) ─── */
.msg-item {{
  border: 1px solid var(--border);
  border-left: 3px solid #2563eb;
  border-radius: var(--radius);
  padding: 12px 14px;
  margin-bottom: 8px;
  background: var(--bg);
}}
.msg-item.sev-wichtig {{ border-left-color: #b45309; }}
.msg-item.sev-kritisch {{ border-left-color: #dc2626; }}
.msg-item.new {{ background: var(--bg-soft); }}
.msg-item-head {{ display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }}
.msg-kicker {{ font-size: 11px; font-weight: 600; color: var(--fg-4); }}
.msg-when {{ font-size: 11px; color: var(--fg-4); flex-shrink: 0; }}
.msg-item-title {{ font-size: 13.5px; font-weight: 600; color: var(--fg); margin-top: 2px; }}
.msg-item-body {{ font-size: 12.5px; color: var(--fg-3); margin-top: 6px; line-height: 1.5; white-space: pre-wrap; overflow-wrap: anywhere; user-select: text; }}
.msg-item-foot {{ display: flex; gap: 8px; justify-content: flex-end; align-items: center; margin-top: 10px; }}
.msg-item-foot:empty {{ display: none; }}
.msg-link, .msg-ack {{
  font: inherit; font-size: 12px; font-weight: 500; padding: 6px 12px; border-radius: 7px;
  border: 1px solid var(--border); background: var(--bg); color: var(--fg); cursor: pointer;
}}
.msg-link:hover {{ background: var(--bg-soft); }}
.msg-ack {{ background: var(--fg); border-color: var(--fg); color: #fff; font-weight: 600; }}
.msg-acked {{ font-size: 11px; color: var(--green); font-weight: 600; }}
.msg-sev {{ font-size: 10px; font-weight: 600; padding: 1px 7px; border-radius: 999px; margin-right: 6px; }}
.msg-sev.sev-wichtig {{ color: #92400e; background: #fffbeb; border: 1px solid #fde68a; }}
.msg-sev.sev-kritisch {{ color: #b91c1c; background: #fef2f2; border: 1px solid #fecaca; }}

/* ─── Workflow Cards (Tab Aktionen) ─── */
.wf-card {{
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
  margin-bottom: 10px;
  background: var(--bg);
}}
.wf-card.running {{
  border-color: var(--fg-3);
  background: var(--bg-soft);
}}
.wf-card-head {{
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}}
.wf-card-name {{
  font-size: 14px;
  font-weight: 600;
  color: var(--fg);
  margin-bottom: 4px;
}}
.wf-card-desc {{
  font-size: 12px;
  color: var(--fg-3);
  line-height: 1.5;
}}
.wf-card-steps {{
  font-size: 11px;
  color: var(--fg-4);
  margin-top: 8px;
  letter-spacing: 0.3px;
  text-transform: uppercase;
}}
.wf-btn {{
  flex-shrink: 0;
  background: var(--fg);
  color: white;
  border: none;
  padding: 8px 14px;
  border-radius: var(--radius-sm);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  font-family: inherit;
  white-space: nowrap;
}}
.wf-btn:hover {{ background: var(--fg-2); }}
.wf-btn:disabled {{ background: var(--fg-5); cursor: not-allowed; }}
.wf-progress {{
  margin-top: 10px;
  background: var(--border);
  border-radius: 999px;
  height: 6px;
  overflow: hidden;
}}
.wf-progress-fill {{
  background: var(--fg);
  height: 100%;
  transition: width 300ms ease;
}}
.wf-running-line {{
  margin-top: 8px;
  font-size: 12px;
  color: var(--fg-2);
  display: flex;
  align-items: center;
  gap: 8px;
}}
.wf-spinner {{
  width: 12px; height: 12px;
  border: 2px solid var(--border-s);
  border-top-color: var(--fg);
  border-radius: 50%;
  animation: spin 800ms linear infinite;
  flex-shrink: 0;
}}
@keyframes spin {{ to {{ transform: rotate(360deg); }} }}

/* ─── Confirm Modal ─── */
.wf-modal-backdrop {{
  position: fixed;
  inset: 0;
  background: rgba(0,0,0,0.4);
  display: none;
  align-items: center;
  justify-content: center;
  z-index: 100;
}}
.wf-modal-backdrop.visible {{ display: flex; }}
.wf-modal {{
  background: var(--bg);
  border-radius: var(--radius);
  width: min(420px, calc(100vw - 32px));
  max-height: calc(100vh - 64px);
  display: flex;
  flex-direction: column;
  box-shadow: 0 12px 40px rgba(0,0,0,0.18);
}}
.wf-modal-head {{
  padding: 18px 20px 8px;
}}
.wf-modal-tag {{
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.5px;
  text-transform: uppercase;
  color: var(--fg-4);
}}
.wf-modal-title {{
  font-size: 16px;
  font-weight: 600;
  margin-top: 4px;
  color: var(--fg);
}}
.wf-modal-body {{
  padding: 4px 20px 16px;
  overflow-y: auto;
}}
.wf-modal-desc {{
  font-size: 13px;
  color: var(--fg-2);
  line-height: 1.5;
  white-space: pre-wrap;
  margin-bottom: 14px;
}}
.wf-modal-steplist {{
  border-top: 1px solid var(--border);
  padding-top: 12px;
}}
.wf-modal-step {{
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 6px 0;
  font-size: 12.5px;
  color: var(--fg-2);
}}
.wf-modal-step-num {{
  width: 22px; height: 22px;
  border: 1px solid var(--border-s);
  border-radius: 50%;
  font-size: 11px;
  font-weight: 600;
  color: var(--fg-3);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}}
.wf-modal-step-type {{
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.3px;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--bg-soft);
  color: var(--fg-3);
}}
.wf-modal-step-type.reboot {{ background: var(--amber-bg); color: var(--amber); }}
.wf-modal-actions {{
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 20px 18px;
  border-top: 1px solid var(--border);
}}
.wf-modal-btn-ghost {{
  background: transparent;
  color: var(--fg-2);
  border: 1px solid var(--border);
  padding: 8px 14px;
  border-radius: var(--radius-sm);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  font-family: inherit;
}}
.wf-modal-btn-ghost:hover {{ background: var(--bg-hover); }}
</style>
</head>
<body>
<div class="app">
  <div class="offline-banner" id="offlineBanner">
    Server nicht erreichbar &mdash; Installation nicht m&ouml;glich
  </div>

  <div class="revoked-overlay" id="revokedOverlay">
    <div class="revoked-icon">!</div>
    <div class="revoked-title">Token wurde widerrufen</div>
    <div class="revoked-msg">
      Dieses Ger&auml;t ist bei {app_name} nicht mehr autorisiert.
      Bitte installieren Sie das Software Center neu, um sich erneut zu registrieren.
    </div>
    <button class="revoked-btn" id="revokedBtn" onclick="openReinstall()">Neu installieren</button>
    <div class="revoked-hint" id="revokedHint">Bei Fragen: IT kontaktieren.</div>
  </div>

  <div class="header">
    <div class="tabs" id="tabs">
      <div class="tab active" data-tab="all">Alle</div>
      <div class="tab" data-tab="updates">Updates <span class="tab-badge" id="updateBadge" style="display:none">0</span></div>
      <div class="tab" data-tab="installed">Installiert</div>
      <div class="tab" data-tab="actions" id="tabActions" style="display:none">Aktionen</div>
      <div class="tab" data-tab="history">Verlauf <span class="tab-badge error" id="historyBadge" style="display:none">0</span></div>
      <div class="tab" data-tab="messages" id="tabMessages" style="display:none">Mitteilungen <span class="tab-badge" id="messagesBadge" style="display:none">0</span></div>
    </div>
  </div>

  <div class="search-bar">
    <input type="text" class="search-input" id="searchInput" placeholder="Suchen..." autocomplete="off" spellcheck="false">
  </div>

  <div class="content" id="content">
    <div class="loading">
      <div class="spinner"></div>
      <div class="loading-text">Pakete werden geladen...</div>
    </div>
  </div>

  <div class="footer">
    <div class="footer-left">
      <button class="btn-refresh" id="btnRefresh" onclick="loadPackages()">Aktualisieren</button>
      <span class="footer-count" id="footerCount"></span>
    </div>
    <div class="footer-status">
      <div class="status-dot" id="statusDot"></div>
      <span class="status-text" id="statusText">Verbinde...</span>
      <span class="footer-version">&middot; v{version}</span>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<div class="wf-modal-backdrop" id="wfConfirmBackdrop">
  <div class="wf-modal" role="dialog" aria-modal="true">
    <div class="wf-modal-head">
      <div class="wf-modal-tag">Aktion bestaetigen</div>
      <div class="wf-modal-title" id="wfConfirmTitle">&mdash;</div>
    </div>
    <div class="wf-modal-body">
      <div class="wf-modal-desc" id="wfConfirmDesc"></div>
      <div class="wf-modal-steplist" id="wfConfirmSteps"></div>
    </div>
    <div class="wf-modal-actions">
      <button class="wf-modal-btn-ghost" id="wfConfirmCancel" onclick="closeWfConfirm()">Abbrechen</button>
      <button class="wf-btn" id="wfConfirmStart">Starten</button>
    </div>
  </div>
</div>

<script>
'use strict';

let packages = [];
let workflows = [];
let activeRun = null;
let activeTab = 'all';
let searchQuery = '';
let busyPkg = null;
let busyWf = null;
let _wfPollTimer = null;
let _wfPendingId = null;
let _queuePollTimer = null;
let _queueCurrent = null;   // was gerade im Installer laeuft (Name oder 'IT-Wartung')
let history = null;         // null = noch nicht geladen
let messages = null;        // Mitteilungen (v2.10); null = noch nicht geladen
let messagesLastSeen = '';

// ─── Init ───
function _initApp() {{
  document.querySelectorAll('.tab').forEach(tab => {{
    tab.addEventListener('click', () => {{
      activeTab = tab.dataset.tab;
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      if (activeTab === 'actions') {{
        renderActions();
        loadWorkflows();
      }} else if (activeTab === 'history') {{
        renderHistory();
        loadHistory();
      }} else if (activeTab === 'messages') {{
        renderMessages();
        loadMessages();
      }} else {{
        renderPackages();
      }}
    }});
  }});
  const searchInput = document.getElementById('searchInput');
  searchInput.addEventListener('input', (e) => {{
    searchQuery = e.target.value.toLowerCase();
    if (activeTab === 'actions') renderActions();
    else if (activeTab === 'history') renderHistory();
    else if (activeTab === 'messages') renderMessages();
    else renderPackages();
  }});
  loadPackages();
  loadWorkflows();
  loadHistory();
  loadMessages();
  pollActiveRun();
}}
// JS-Fehler ins Client-Log (tray.log) — sonst sieht sie niemand
function _logJs(msg) {{
  try {{ if (window.pywebview && pywebview.api && pywebview.api.log_js) pywebview.api.log_js(String(msg).slice(0, 500)); }} catch (e) {{}}
}}
window.addEventListener('error', e => _logJs((e.message || 'Fehler') + ' @' + (e.lineno || '?') + ':' + (e.colno || '?')));
window.addEventListener('unhandledrejection', e => _logJs('Promise: ' + ((e.reason && e.reason.message) || e.reason)));
// pywebview Bridge ist erst nach 'pywebviewready' verfuegbar
if (window.pywebview) {{ _initApp(); }}
else {{ window.addEventListener('pywebviewready', _initApp); }}

async function loadPackages() {{
  // Stale-while-revalidate: letzte bekannte Liste sofort rendern (Fenster
  // fuehlt sich instant an), frische Daten laufen im Hintergrund nach.
  // Mit einem choco/custom-Paket in der Whitelist macht der Server pro
  // Abruf einen Tactical-Roundtrip — das dauerte sonst sichtbar.
  let hadContent = Array.isArray(packages) && packages.length > 0;
  if (!hadContent) {{
    try {{
      const cached = await pywebview.api.get_cached_packages();
      if (cached && cached.length) {{
        packages = cached;
        hadContent = true;
        updateCounts();
        renderPackages();
      }}
    }} catch (e) {{}}
  }}
  if (!hadContent) showLoading();
  try {{
    const result = await pywebview.api.get_packages();
    packages = result;
    updateCounts();
    renderPackages();
    setOnlineState(true);
    scheduleQueuePoll();
  }} catch (e) {{
    const msg = e.message || 'Verbindungsfehler';
    if (msg.indexOf('__TOKEN_REVOKED__') !== -1) {{
      showRevokedOverlay();
      return;
    }}
    // Cache sichtbar lassen wenn vorhanden — nur Offline-Banner zeigen
    if (!hadContent) showError(msg);
    setOnlineState(false);
  }}
}}

let _revokedShown = false;
function showRevokedOverlay() {{
  if (_revokedShown) return;
  _revokedShown = true;
  const ov = document.getElementById('revokedOverlay');
  if (ov) ov.classList.add('visible');
  // Reinstall-URL asynchron nachladen damit der Button sinnvoll funktioniert
  (async () => {{
    try {{
      const url = await pywebview.api.get_reinstall_url();
      const btn = document.getElementById('revokedBtn');
      if (btn) btn.dataset.url = url || '';
    }} catch (e) {{}}
  }})();
}}

async function openReinstall() {{
  const btn = document.getElementById('revokedBtn');
  let url = (btn && btn.dataset.url) || '';
  if (!url) {{
    try {{ url = await pywebview.api.get_reinstall_url(); }} catch (e) {{}}
  }}
  if (!url) {{
    const hint = document.getElementById('revokedHint');
    if (hint) hint.textContent = 'Bitte IT-Support kontaktieren — keine Reinstall-URL konfiguriert.';
    return;
  }}
  try {{
    if (window.pywebview && pywebview.api && pywebview.api.open_external) {{
      await pywebview.api.open_external(url);
      return;
    }}
  }} catch (e) {{}}
  // Fallback: browser-internal navigation
  window.open(url, '_blank');
}}

function updateCounts() {{
  const installed = packages.filter(p => p.installed).length;
  const updates = packages.filter(p => p.update_available).length;
  const total = packages.length;

  document.getElementById('footerCount').textContent =
    total + ' ' + (total === 1 ? 'Paket' : 'Pakete') + ' \\u00B7 ' + installed + ' installiert';

  const badge = document.getElementById('updateBadge');
  if (updates > 0) {{
    badge.textContent = updates;
    badge.style.display = 'inline-block';
  }} else {{
    badge.style.display = 'none';
  }}
}}

function getFilteredPackages() {{
  let filtered = [...packages];

  // Tab filter
  if (activeTab === 'updates') {{
    filtered = filtered.filter(p => p.update_available);
  }} else if (activeTab === 'installed') {{
    filtered = filtered.filter(p => p.installed);
  }}

  // Search filter
  if (searchQuery) {{
    filtered = filtered.filter(p =>
      p.display_name.toLowerCase().includes(searchQuery) ||
      p.name.toLowerCase().includes(searchQuery)
    );
  }}

  // Sort: updates first, then alphabetical
  filtered.sort((a, b) => {{
    if (a.update_available && !b.update_available) return -1;
    if (!a.update_available && b.update_available) return 1;
    return a.display_name.localeCompare(b.display_name);
  }});

  return filtered;
}}

function renderPackages() {{
  if (activeTab === 'actions') {{ renderActions(); return; }}
  if (activeTab === 'history') {{ renderHistory(); return; }}
  if (activeTab === 'messages') {{ renderMessages(); return; }}
  const content = document.getElementById('content');
  const filtered = getFilteredPackages();

  if (filtered.length === 0) {{
    if (searchQuery) {{
      content.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">?</div>
          <div class="empty-title">Keine Treffer</div>
          <div class="empty-detail">Kein Paket passt zur Suche &bdquo;${{escHtml(searchQuery)}}&ldquo;</div>
        </div>`;
    }} else if (activeTab === 'updates') {{
      content.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon" style="background:var(--green-bg);border-color:var(--green-border);color:var(--green)">\\u2713</div>
          <div class="empty-title">Alles aktuell</div>
          <div class="empty-detail">Keine Updates verf\\u00FCgbar</div>
        </div>`;
    }} else if (activeTab === 'installed') {{
      content.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">0</div>
          <div class="empty-title">Nichts installiert</div>
          <div class="empty-detail">Installiere Software aus dem Tab &bdquo;Alle&ldquo;</div>
        </div>`;
    }} else {{
      content.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">!</div>
          <div class="empty-title">Keine Pakete verf\\u00FCgbar</div>
          <div class="empty-detail">Der Administrator hat noch keine Software freigegeben.</div>
        </div>`;
    }}
    return;
  }}

  // Group by category in "all" tab
  let html = '';
  if (activeTab === 'all' && !searchQuery) {{
    const groups = {{}};
    filtered.forEach(p => {{
      const cat = p.category || 'Allgemein';
      if (!groups[cat]) groups[cat] = [];
      groups[cat].push(p);
    }});
    const sortedCats = Object.keys(groups).sort();
    sortedCats.forEach(cat => {{
      html += `<div class="cat-header"><span class="cat-name">${{escHtml(cat)}}</span><span class="cat-count">${{groups[cat].length}}</span></div>`;
      groups[cat].forEach(p => {{ html += renderRow(p); }});
    }});
  }} else {{
    filtered.forEach(p => {{ html += renderRow(p); }});
  }}

  content.innerHTML = html;
}}

function renderRow(pkg) {{
  const initial = (pkg.display_name || '?')[0].toUpperCase();
  const isBusy = busyPkg === pkg.name;
  const isUpdate = pkg.update_available;
  const isDowngrade = pkg.downgrade_available && !isUpdate;
  const isInstalled = pkg.installed && !isUpdate && !isDowngrade;

  let rowClass = 'pkg-row';
  if (isUpdate) rowClass += ' update-row';
  else if (isDowngrade) rowClass += ' update-row';
  else if (isInstalled) rowClass += ' installed';

  // Meta line
  let meta = '';
  let source;
  if (pkg.type === 'custom') {{
    source = 'Eigenes Paket';
  }} else if (pkg.type === 'plugin') {{
    source = (pkg.plugin_host_label || 'Plugin') + ' Plugin';
  }} else {{
    source = pkg.type;
  }}
  if (isUpdate && pkg.installed_version_label && pkg.current_version_label) {{
    meta = `<span class="update-label">Update: ${{escHtml(pkg.installed_version_label)}} \\u2192 ${{escHtml(pkg.current_version_label)}}</span>`;
  }} else if (isUpdate) {{
    meta = `<span class="update-label">Update verf\\u00FCgbar</span>`;
  }} else if (isDowngrade && pkg.installed_version_label && pkg.current_version_label) {{
    meta = `<span class="update-label">Wechsel: ${{escHtml(pkg.installed_version_label)}} \\u2192 ${{escHtml(pkg.current_version_label)}}</span>`;
  }} else if (isDowngrade) {{
    meta = `<span class="update-label">Auf gepinnte Version wechseln</span>`;
  }} else if (pkg.installed && pkg.version) {{
    meta = `${{escHtml(source)}} \\u00B7 ${{escHtml(pkg.version)}}`;
  }} else if (pkg.installed) {{
    meta = `${{escHtml(source)}} \\u00B7 Installiert`;
  }} else {{
    meta = escHtml(source);
    if (pkg.current_version_label) meta += ' \\u00B7 ' + escHtml(pkg.current_version_label);
  }}

  // Button
  let btn = '';
  if (isBusy) {{
    btn = `<button class="btn btn-busy">...</button>`;
  }} else if (isUpdate) {{
    // Update-State: primary "Updaten" + sekundaerer ghost "Deinstallieren"
    // Wenn hide_uninstall=true (Plugin/Required), nur Updaten anzeigen.
    const uninstBtn = pkg.hide_uninstall
      ? ''
      : `<button class="btn btn-uninstall-ghost" onclick="doUninstall('${{escAttr(pkg.name)}}')">Deinstallieren</button>`;
    btn = `<button class="btn btn-update" onclick="doInstall('${{escAttr(pkg.name)}}')">Updaten</button>${{uninstBtn}}`;
  }} else if (isDowngrade) {{
    // Downgrade AUF den Pin: primary "Auf <pin>" + ghost Deinstallieren.
    const uninstBtnD = pkg.hide_uninstall
      ? ''
      : `<button class="btn btn-uninstall-ghost" onclick="doUninstall('${{escAttr(pkg.name)}}')">Deinstallieren</button>`;
    const tgtLbl = pkg.current_version_label ? escHtml(pkg.current_version_label) : 'Pin';
    btn = `<button class="btn btn-update" onclick="doDowngrade('${{escAttr(pkg.name)}}')">Auf ${{tgtLbl}}</button>${{uninstBtnD}}`;
  }} else if (isInstalled) {{
    if (pkg.hide_uninstall) {{
      btn = `<span class="btn btn-installed">Installiert</span>`;
    }} else {{
      btn = `<span class="btn btn-installed" onmouseenter="this.innerHTML='Deinstallieren';this.className='btn btn-uninstall'" onmouseleave="this.innerHTML='Installiert';this.className='btn btn-installed'" onclick="doUninstall('${{escAttr(pkg.name)}}')">Installiert</span>`;
    }}
  }} else {{
    btn = `<button class="btn btn-install" onclick="doInstall('${{escAttr(pkg.name)}}')">Installieren</button>`;
  }}

  // Offene Aktion aus der Warteschlange (laeuft oder wartet)
  const op = pkg.op;
  if (op && !isBusy) {{
    const verb = op.action === 'uninstall' ? 'Deinstallation'
      : op.action === 'downgrade' ? 'Versionswechsel'
      : (pkg.installed ? 'Update' : 'Installation');
    if (op.status === 'queued') {{
      let t = verb + ' wartet';
      if (op.position) t += ' \\u00B7 Position ' + op.position;
      if (op.reason) t += ' \\u00B7 ' + op.reason;
      else if (_queueCurrent) t += ' \\u00B7 nach \\u201E' + _queueCurrent + '\\u201C';
      meta = `<span class="op-label">${{escHtml(t)}}</span>`;
      btn = op.can_cancel
        ? `<button class="btn btn-queue-cancel" onclick="doCancelQueued(${{Number(op.log_id)}}, '${{escAttr(pkg.name)}}')">Abbrechen</button>`
        : `<span class="btn btn-queued">Wartet</span>`;
    }} else {{
      meta = `<span class="op-label">${{escHtml(verb)}} l\\u00E4uft \\u2026</span>`;
      btn = `<button class="btn btn-busy">L\\u00E4uft\\u2026</button>`;
    }}
  }}

  return `
    <div class="${{rowClass}}" data-name="${{escAttr(pkg.name)}}">
      <div class="pkg-avatar">${{escHtml(initial)}}</div>
      <div class="pkg-info">
        <div class="pkg-name">${{escHtml(pkg.display_name)}}</div>
        <div class="pkg-meta">${{meta}}</div>
      </div>
      <div class="pkg-action">${{btn}}</div>
    </div>`;
}}

async function doInstall(name) {{
  if (busyPkg) {{
    showToast('Bitte warten \\u2014 andere Aktion l\\u00E4uft noch.', false);
    return;
  }}
  // Pre-Install Process-Check: schauen ob blockierende Anwendung lokal laeuft
  const pkg = (packages || []).find(p => p.name === name);
  if (pkg && pkg.process_check) {{
    try {{
      const running = await pywebview.api.check_running_processes(pkg.process_check);
      if (running && running.length > 0) {{
        const proceed = await showProcessRunningDialog(pkg.display_name || name, running);
        if (!proceed) return;
      }}
    }} catch (e) {{
      // Check fail → einfach weitermachen, Server-side check fangt es notfalls
    }}
  }}
  busyPkg = name;
  renderPackages();
  try {{
    const msg = await pywebview.api.install_package(name);
    showToast(msg, true);
    setTimeout(loadPackages, 800);
  }} catch (e) {{
    const m = e.message || 'Fehler bei Installation';
    if (m.indexOf('__TOKEN_REVOKED__') !== -1) {{ showRevokedOverlay(); return; }}
    showToast(m, false);
  }} finally {{
    busyPkg = null;
    renderPackages();
  }}
}}

function showProcessRunningDialog(displayName, runningNames) {{
  return new Promise(resolve => {{
    const ov = document.createElement('div');
    ov.className = 'proc-modal-overlay';
    const list = runningNames.map(n => '<li><code>' + escHtml(n) + '.exe</code></li>').join('');
    ov.innerHTML = `
      <div class="proc-modal">
        <div class="proc-modal-icon">!</div>
        <div class="proc-modal-title">${{escHtml(displayName)}} ist ge\\u00f6ffnet</div>
        <div class="proc-modal-body">
          Bitte <strong>${{escHtml(displayName)}}</strong> erst schlie\\u00dfen, sonst kann
          die Installation/das Update nicht abgeschlossen werden.
          <ul>${{list}}</ul>
        </div>
        <div class="proc-modal-actions">
          <button class="proc-btn proc-btn-cancel">Abbrechen</button>
          <button class="proc-btn proc-btn-retry">Ich habe geschlossen</button>
        </div>
      </div>`;
    document.body.appendChild(ov);
    const cleanup = (val) => {{ ov.remove(); resolve(val); }};
    ov.querySelector('.proc-btn-cancel').onclick = () => cleanup(false);
    ov.querySelector('.proc-btn-retry').onclick = async () => {{
      // Recheck — wenn noch offen, Modal aktualisieren
      try {{
        const still = await pywebview.api.check_running_processes(runningNames.join(','));
        if (still && still.length > 0) {{
          ov.querySelector('.proc-modal-title').textContent = displayName + ' ist immer noch ge\\u00f6ffnet';
          ov.querySelector('.proc-modal-body ul').innerHTML = still.map(n => '<li><code>' + escHtml(n) + '.exe</code></li>').join('');
          return;
        }}
      }} catch(e) {{}}
      cleanup(true);
    }};
  }});
}}

async function doUninstall(name) {{
  if (busyPkg) {{
    showToast('Bitte warten \\u2014 andere Aktion l\\u00E4uft noch.', false);
    return;
  }}
  busyPkg = name;
  renderPackages();
  try {{
    const msg = await pywebview.api.uninstall_package(name);
    showToast(msg, true);
    setTimeout(loadPackages, 800);
  }} catch (e) {{
    const m = e.message || 'Fehler bei Deinstallation';
    if (m.indexOf('__TOKEN_REVOKED__') !== -1) {{ showRevokedOverlay(); return; }}
    showToast(m, false);
  }} finally {{
    busyPkg = null;
    renderPackages();
  }}
}}

async function doDowngrade(name) {{
  if (busyPkg) {{
    showToast('Bitte warten \\u2014 andere Aktion l\\u00E4uft noch.', false);
    return;
  }}
  const pkg = (packages || []).find(p => p.name === name);
  const tgt = (pkg && pkg.current_version_label) || '';
  const proceed = await showDowngradeConfirm((pkg && pkg.display_name) || name, tgt);
  if (!proceed) return;
  busyPkg = name;
  renderPackages();
  try {{
    const msg = await pywebview.api.downgrade_package(name);
    showToast(msg, true);
    setTimeout(loadPackages, 800);
  }} catch (e) {{
    const m = e.message || 'Fehler beim Zur\\u00FCckstufen';
    if (m.indexOf('__TOKEN_REVOKED__') !== -1) {{ showRevokedOverlay(); return; }}
    showToast(m, false);
  }} finally {{
    busyPkg = null;
    renderPackages();
  }}
}}

function showDowngradeConfirm(displayName, targetVer) {{
  return new Promise(resolve => {{
    const ov = document.createElement('div');
    ov.className = 'proc-modal-overlay';
    const tv = targetVer ? escHtml(targetVer) : 'gepinnte Version';
    ov.innerHTML = `
      <div class="proc-modal">
        <div class="proc-modal-icon">\\u2193</div>
        <div class="proc-modal-title">${{escHtml(displayName)}} auf ${{tv}} wechseln</div>
        <div class="proc-modal-body">
          Die aktuelle Version wird deinstalliert und die gepinnte Version installiert.
          Lokale App-Daten k\\u00F6nnen dabei verloren gehen. Das kann ein paar Minuten dauern.
        </div>
        <div class="proc-modal-actions">
          <button class="proc-btn proc-btn-cancel">Abbrechen</button>
          <button class="proc-btn proc-btn-retry">Zur\\u00FCckstufen</button>
        </div>
      </div>`;
    document.body.appendChild(ov);
    const cleanup = (val) => {{ ov.remove(); resolve(val); }};
    ov.querySelector('.proc-btn-cancel').onclick = () => cleanup(false);
    ov.querySelector('.proc-btn-retry').onclick = () => cleanup(true);
  }});
}}

// ─── UI Helpers ───

// ─── Verlauf ───
async function loadHistory() {{
  try {{
    const r = await pywebview.api.get_history();
    if (Array.isArray(r)) history = r;
  }} catch (e) {{}}
  updateHistoryBadge();
  if (activeTab === 'history') renderHistory();
}}

function _parseUtc(ts) {{
  if (!ts) return null;
  const d = new Date(String(ts).replace(' ', 'T') + 'Z');
  return isNaN(d.getTime()) ? null : d;
}}

function _fmtWhen(ts) {{
  const d = _parseUtc(ts);
  if (!d) return '';
  const now = new Date();
  const hm = d.toLocaleTimeString('de-DE', {{ hour: '2-digit', minute: '2-digit' }});
  if (d.toDateString() === now.toDateString()) return 'heute ' + hm;
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return 'gestern ' + hm;
  return d.toLocaleDateString('de-DE', {{ day: '2-digit', month: '2-digit' }}) + ' ' + hm;
}}

function updateHistoryBadge() {{
  const badge = document.getElementById('historyBadge');
  if (!badge) return;
  const since = Date.now() - 24 * 3600 * 1000;
  const n = (history || []).filter(h => h.status === 'error' && (_parseUtc(h.completed_at || h.created_at) || 0) > since).length;
  badge.textContent = n;
  badge.style.display = n > 0 ? 'inline-block' : 'none';
}}

const _HIST_VERB = {{ install: 'Installation', upgrade: 'Update', uninstall: 'Deinstallation', downgrade: 'Versionswechsel', reinstall: 'Neuinstallation' }};

function renderHistory() {{
  const content = document.getElementById('content');
  if (history === null) {{
    content.innerHTML = `<div class="loading"><div class="spinner"></div><div class="loading-text">Verlauf wird geladen...</div></div>`;
    return;
  }}
  let items = history.slice();
  if (searchQuery) items = items.filter(h => (h.display_name || '').toLowerCase().includes(searchQuery));
  if (!items.length) {{
    content.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">\u2713</div>
        <div class="empty-title">Noch nichts passiert</div>
        <div class="empty-detail">Hier erscheinen die Installationen der letzten 30 Tage.</div>
      </div>`;
    return;
  }}
  content.innerHTML = items.map(h => {{
    const st = h.status === 'success' ? 'success' : (h.status === 'error' ? 'error' : '');
    const verb = h.action === 'install' && h.pkg_type === 'client_update' ? 'Update' : (_HIST_VERB[h.action] || 'Aktion');
    const who = h.own ? '' : ' \u00B7 durch IT';
    const when = _fmtWhen(h.completed_at || h.created_at);
    let extra = '';
    if (h.reason) extra += `<div class="hist-reason">${{escHtml(h.reason)}}</div>`;
    if (h.detail && h.status === 'error') {{
      extra += `<div class="hist-detail-toggle" onclick="this.nextElementSibling.classList.toggle('open')">Technische Details</div>`
             + `<div class="hist-detail">${{escHtml(h.detail)}}</div>`;
    }}
    return `
      <div class="hist-row ${{st}}">
        <div class="hist-head">
          <div class="hist-name">${{escHtml(h.display_name)}}</div>
          <span class="hist-pill ${{st}}">${{escHtml(h.status_label || h.status)}}</span>
        </div>
        <div class="hist-meta">${{escHtml(verb)}} \u00B7 ${{escHtml(when)}}${{who}}</div>
        ${{extra}}
      </div>`;
  }}).join('');
}}

// ─── Mitteilungen (v2.10) ───
async function loadMessages() {{
  try {{
    const r = await pywebview.api.get_messages();
    if (r && Array.isArray(r.items)) {{
      messages = r.items;
      messagesLastSeen = r.last_seen || '';
    }}
  }} catch (e) {{}}
  const tab = document.getElementById('tabMessages');
  if (tab && messages && messages.length) tab.style.display = '';
  updateMessagesBadge();
  if (activeTab === 'messages') renderMessages();
}}

function _msgIsNew(m) {{
  return !messagesLastSeen || String(m.fire_at || '') > messagesLastSeen;
}}

function updateMessagesBadge() {{
  const badge = document.getElementById('messagesBadge');
  if (!badge) return;
  const n = (messages || []).filter(m => _msgIsNew(m) || (m.severity === 'kritisch' && !m.acked)).length;
  badge.textContent = n;
  badge.style.display = n > 0 && activeTab !== 'messages' ? 'inline-block' : 'none';
}}

function renderMessages() {{
  const content = document.getElementById('content');
  if (messages === null) {{
    content.innerHTML = `<div class="loading"><div class="spinner"></div><div class="loading-text">Mitteilungen werden geladen...</div></div>`;
    return;
  }}
  let items = messages.slice();
  if (searchQuery) items = items.filter(m => ((m.title || '') + ' ' + (m.body || '')).toLowerCase().includes(searchQuery));
  if (!items.length) {{
    content.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">\u2709</div>
        <div class="empty-title">Keine Mitteilungen</div>
        <div class="empty-detail">Hier erscheinen Hinweise der IT aus den letzten 30 Tagen.</div>
      </div>`;
    return;
  }}
  content.innerHTML = items.map(m => {{
    const sev = ['info', 'wichtig', 'kritisch'].includes(m.severity) ? m.severity : 'info';
    const needsAck = sev === 'kritisch' && !m.acked;
    let foot = '';
    if (m.link_url) foot += `<button class="msg-link" onclick="openMessageLink(${{Number(m.id)}})">${{escHtml(m.link_label || '\u00D6ffnen')}}</button>`;
    if (needsAck) foot += `<button class="msg-ack" onclick="ackMessage(${{Number(m.id)}}, this)">Verstanden</button>`;
    else if (sev === 'kritisch') foot += `<span class="msg-acked">Best\u00E4tigt</span>`;
    return `
      <div class="msg-item sev-${{sev}}${{_msgIsNew(m) ? ' new' : ''}}">
        <div class="msg-item-head">
          <span class="msg-kicker">${{sev !== 'info' ? `<span class="msg-sev sev-${{sev}}">${{sev === 'kritisch' ? 'Kritisch' : 'Wichtig'}}</span>` : ''}}${{escHtml(m.header || '')}}</span>
          <span class="msg-when">${{escHtml(_fmtWhen(m.fire_at))}}</span>
        </div>
        <div class="msg-item-title">${{escHtml(m.title || '')}}</div>
        ${{m.body ? `<div class="msg-item-body">${{escHtml(m.body)}}</div>` : ''}}
        <div class="msg-item-foot">${{foot}}</div>
      </div>`;
  }}).join('');
  updateMessagesBadge();
  try {{ pywebview.api.messages_seen(); }} catch (e) {{}}
}}

async function ackMessage(id, btn) {{
  if (btn) btn.disabled = true;
  let ok = false;
  try {{ ok = await pywebview.api.ack_message(id); }} catch (e) {{}}
  if (!ok) {{
    if (btn) btn.disabled = false;
    showToast('Best\u00E4tigung fehlgeschlagen \u2014 bitte erneut versuchen.', false);
    return;
  }}
  await loadMessages();
}}

function openMessageLink(id) {{
  try {{ pywebview.api.open_message_link(id); }} catch (e) {{}}
}}

// ─── Warteschlange ───
function scheduleQueuePoll() {{
  if (_queuePollTimer) {{ clearTimeout(_queuePollTimer); _queuePollTimer = null; }}
  if (!(packages || []).some(p => p.op)) {{ _queueCurrent = null; return; }}
  _queuePollTimer = setTimeout(pollQueue, 4000);
}}

// Leichtgewichtig: /queue statt /packages (das macht ggf. einen Tactical-
// Roundtrip). Erst wenn ein Eintrag fertig ist, wird die Liste neu geladen.
async function pollQueue() {{
  _queuePollTimer = null;
  let q = null;
  try {{ q = await pywebview.api.get_queue(); }} catch (e) {{}}
  if (!q) {{ scheduleQueuePoll(); return; }}
  const cur = (q.installer && q.installer.current) || null;
  let finished = false, changed = cur !== _queueCurrent;
  _queueCurrent = cur;
  const byId = {{}};
  (q.items || []).forEach(i => {{ byId[i.log_id] = i; }});
  (packages || []).forEach(p => {{
    if (!p.op) return;
    const i = byId[p.op.log_id];
    if (!i) {{ finished = true; return; }}
    const pos = i.position || null, reason = i.reason || null;
    if (i.status !== p.op.status || pos !== (p.op.position || null) || reason !== (p.op.reason || null)) {{
      p.op.status = i.status; p.op.position = pos; p.op.reason = reason;
      if (i.status !== 'queued') p.op.can_cancel = false;
      changed = true;
    }}
  }});
  if (finished) {{
    const doneIds = (packages || []).filter(p => p.op && !byId[p.op.log_id]).map(p => p.op.log_id);
    // Status kommt nach dem Callback per Re-Scan — einmal sofort, einmal spaeter
    await loadPackages();
    await loadHistory();
    (history || []).filter(h => doneIds.includes(h.log_id) && h.status === 'error').forEach(h => {{
      showToast(h.display_name + ': fehlgeschlagen \u2014 ' + (h.reason || 'siehe Verlauf'), false);
    }});
    setTimeout(loadPackages, 15000);
    return;
  }}
  if (changed && activeTab !== 'actions') renderPackages();
  scheduleQueuePoll();
}}

async function doCancelQueued(logId, name) {{
  const pkg = (packages || []).find(p => p.name === name);
  const dn = (pkg && pkg.display_name) || name;
  const proceed = await showCancelQueuedConfirm(dn);
  if (!proceed) return;
  try {{
    const r = await pywebview.api.cancel_queue_item(logId);
    showToast((r && r.message) || 'Aus der Warteschlange entfernt.', !!(r && r.ok));
  }} catch (e) {{
    showToast(e.message || 'Abbrechen fehlgeschlagen', false);
  }}
  loadPackages();
}}

function showCancelQueuedConfirm(displayName) {{
  return new Promise(resolve => {{
    const ov = document.createElement('div');
    ov.className = 'proc-modal-overlay';
    ov.innerHTML = `
      <div class="proc-modal">
        <div class="proc-modal-icon">\\u00D7</div>
        <div class="proc-modal-title">${{escHtml(displayName)}} aus der Warteschlange nehmen?</div>
        <div class="proc-modal-body">
          Die Aktion wurde noch nicht gestartet und wird dann nicht ausgef\\u00FChrt.
        </div>
        <div class="proc-modal-actions">
          <button class="proc-btn proc-btn-cancel">Behalten</button>
          <button class="proc-btn proc-btn-retry">Entfernen</button>
        </div>
      </div>`;
    document.body.appendChild(ov);
    const cleanup = (val) => {{ ov.remove(); resolve(val); }};
    ov.querySelector('.proc-btn-cancel').onclick = () => cleanup(false);
    ov.querySelector('.proc-btn-retry').onclick = () => cleanup(true);
  }});
}}

function showLoading() {{
  document.getElementById('content').innerHTML = `
    <div class="loading">
      <div class="spinner"></div>
      <div class="loading-text">Pakete werden geladen...</div>
    </div>`;
}}

function showError(msg) {{
  document.getElementById('content').innerHTML = `
    <div class="error-state">
      <div class="error-icon">!</div>
      <div class="error-title">Verbindungsfehler</div>
      <div class="error-detail">${{escHtml(msg)}}</div>
      <button class="btn-retry" onclick="loadPackages()">Erneut versuchen</button>
    </div>`;
}}

let toastTimer = null;
function showToast(msg, success) {{
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast visible ' + (success ? 'success' : 'error');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {{
    el.className = 'toast';
    toastTimer = null;
  }}, 3200);
}}

function setOnlineState(online) {{
  const banner = document.getElementById('offlineBanner');
  const dot = document.getElementById('statusDot');
  const text = document.getElementById('statusText');
  if (online) {{
    banner.classList.remove('visible');
    dot.classList.remove('offline');
    text.textContent = 'Verbunden';
  }} else {{
    banner.classList.add('visible');
    dot.classList.add('offline');
    text.textContent = 'Offline';
  }}
}}

function escHtml(s) {{
  if (!s) return '';
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

// Fuer Werte in onclick="f('...')": erst JS-escapen, dann HTML-escapen —
// der HTML-Parser dekodiert Entities (&#39; → ') bevor das JS laeuft, ohne
// &→&amp; koennte ein Wert den JS-String aufbrechen.
function escAttr(s) {{
  if (!s) return '';
  return String(s).replace(/\\\\/g,'\\\\\\\\').replace(/'/g,"\\\\'")
    .replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}}

// ─── Workflows (Tab Aktionen) ───
async function loadWorkflows() {{
  try {{
    const result = await pywebview.api.list_workflows();
    workflows = Array.isArray(result) ? result : [];
  }} catch (e) {{
    workflows = [];
  }}
  updateActionsTabVisibility();
  if (activeTab === 'actions') renderActions();
}}

function updateActionsTabVisibility() {{
  const tab = document.getElementById('tabActions');
  if (!tab) return;
  const show = workflows.length > 0 || !!activeRun;
  tab.style.display = show ? '' : 'none';
}}

function renderActions() {{
  const content = document.getElementById('content');
  if (!workflows.length && !activeRun) {{
    content.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">!</div>
        <div class="empty-title">Keine Aktionen verf\\u00FCgbar</div>
        <div class="empty-detail">Der Administrator hat noch keine Workflows freigegeben.</div>
      </div>`;
    return;
  }}
  const filtered = searchQuery
    ? workflows.filter(w => (w.name||'').toLowerCase().includes(searchQuery) || (w.description||'').toLowerCase().includes(searchQuery))
    : workflows.slice();
  let html = '';
  filtered.forEach(w => {{ html += renderWfCard(w); }});
  content.innerHTML = html;
}}

function renderWfCard(wf) {{
  const running = !!activeRun && activeRun.workflow_id === wf.id;
  const someoneRunning = !!activeRun;
  const totalSteps = (wf.steps || []).length;
  const stepInfo = totalSteps + ' Schritt' + (totalSteps !== 1 ? 'e' : '');
  let body = '';
  if (running) {{
    const cur = Number(activeRun.current_step) || 0;
    const total = Number(activeRun.total_steps) || totalSteps || 1;
    const pct = Math.min(100, Math.round((cur / total) * 100));
    body = `
      <div class="wf-running-line">
        <div class="wf-spinner"></div>
        <div>Schritt ${{cur + 1}}/${{total}} &middot; ${{escHtml(activeRun.current_step_label || '')}}</div>
      </div>
      <div class="wf-progress"><div class="wf-progress-fill" style="width:${{pct}}%"></div></div>
    `;
  }}
  const btnDisabled = someoneRunning || busyWf === wf.id;
  const btnLabel = running ? 'L\\u00E4uft\\u2026' : (someoneRunning ? 'Warten\\u2026' : 'Ausf\\u00FChren');
  return `
    <div class="wf-card ${{running ? 'running' : ''}}">
      <div class="wf-card-head">
        <div style="min-width:0;flex:1">
          <div class="wf-card-name">${{escHtml(wf.name)}}</div>
          ${{wf.description ? `<div class="wf-card-desc">${{escHtml(wf.description)}}</div>` : ''}}
          <div class="wf-card-steps">${{escHtml(stepInfo)}}</div>
        </div>
        <button class="wf-btn" ${{btnDisabled ? 'disabled' : ''}} onclick="openWfConfirm(${{Number(wf.id)}})">${{btnLabel}}</button>
      </div>
      ${{body}}
    </div>
  `;
}}

function openWfConfirm(workflowId) {{
  const wf = workflows.find(w => w.id === workflowId);
  if (!wf) return;
  _wfPendingId = workflowId;
  document.getElementById('wfConfirmTitle').textContent = wf.name;
  document.getElementById('wfConfirmDesc').textContent = wf.description || 'Keine Beschreibung vorhanden.';
  const stepsHtml = (wf.steps || []).map((s, i) => {{
    const typeCls = (s.type || '').toLowerCase();
    return `<div class="wf-modal-step">
      <div class="wf-modal-step-num">${{i + 1}}</div>
      <span class="wf-modal-step-type ${{escHtml(typeCls)}}">${{escHtml(s.type || '')}}</span>
      <span>${{escHtml(s.label || '')}}</span>
    </div>`;
  }}).join('');
  document.getElementById('wfConfirmSteps').innerHTML = stepsHtml ||
    '<div style="font-size:12px;color:var(--fg-4)">Keine Schritte definiert.</div>';
  const startBtn = document.getElementById('wfConfirmStart');
  startBtn.disabled = false;
  startBtn.textContent = 'Starten';
  startBtn.onclick = () => doStartWorkflow(workflowId);
  document.getElementById('wfConfirmBackdrop').classList.add('visible');
}}

function closeWfConfirm() {{
  _wfPendingId = null;
  document.getElementById('wfConfirmBackdrop').classList.remove('visible');
}}

async function doStartWorkflow(workflowId) {{
  const startBtn = document.getElementById('wfConfirmStart');
  startBtn.disabled = true;
  startBtn.textContent = 'Starte\\u2026';
  busyWf = workflowId;
  try {{
    const res = await pywebview.api.start_workflow(workflowId);
    if (res && res.ok) {{
      showToast('Workflow gestartet');
      closeWfConfirm();
      await pollActiveRun();
      if (activeTab === 'actions') renderActions();
    }} else {{
      const msg = (res && res.message) || 'Fehler beim Starten';
      startBtn.disabled = false;
      startBtn.textContent = 'Starten';
      showToast(msg);
    }}
  }} catch (e) {{
    startBtn.disabled = false;
    startBtn.textContent = 'Starten';
    showToast((e && e.message) || 'Fehler beim Starten');
  }} finally {{
    busyWf = null;
  }}
}}

async function pollActiveRun() {{
  try {{
    const res = await pywebview.api.get_active_workflow_run();
    activeRun = (res && res.id) ? res : null;
  }} catch (e) {{
    activeRun = null;
  }}
  updateActionsTabVisibility();
  if (activeTab === 'actions') renderActions();
  // Poll alle 5s solange ein Run aktiv ist; sonst alle 30s zum Update-Check
  if (_wfPollTimer) clearTimeout(_wfPollTimer);
  _wfPollTimer = setTimeout(pollActiveRun, activeRun ? 5000 : 30000);
}}
</script>
</body>
</html>"""


# ─────────────────────────────────────────────────────── Python API Bridge ────

_TOKEN_REVOKED_MARKER = "__TOKEN_REVOKED__"


def _format_http_error(e: Exception) -> str:
    """Konvertiert httpx-Fehler in eine UI-taugliche Fehlermeldung.
    401 -> Marker damit das Frontend ein Overlay zeigt statt Toast."""
    import httpx
    if isinstance(e, httpx.HTTPStatusError):
        if e.response.status_code == 401:
            return _TOKEN_REVOKED_MARKER
        try:
            detail = e.response.json().get("detail", str(e))
        except Exception:
            detail = str(e)
        return f"HTTP {e.response.status_code}: {detail}"
    return str(e)


# Letzte erfolgreich geladene Paketliste — modul-global damit sie
# Fenster-Schliessen ueberlebt. Stale-while-revalidate: beim Oeffnen sofort
# rendern, frische Daten kommen im Hintergrund nach.
_PKG_CACHE: list[dict] | None = None


class PackageApi:
    """JS-to-Python bridge exposed via pywebview js_api."""

    def __init__(self, api_client: KioskApiClient):
        self._api = api_client

    def get_cached_packages(self):
        """Letzte bekannte Paketliste (oder None) — rein lokal, kein Netz."""
        return _PKG_CACHE

    def get_packages(self) -> list[dict]:
        """Returns package list as list of dicts for JS consumption.
        Bei 401 wird `__TOKEN_REVOKED__` geraised damit das Frontend
        das Overlay statt eines Toasts zeigt."""
        global _PKG_CACHE
        try:
            pkgs = self._api.get_packages()
            result = [
                {
                    "name": p.name,
                    "display_name": p.display_name,
                    "version": p.version,
                    "installed": p.installed,
                    "category": p.category,
                    "type": p.type,
                    "publisher": p.publisher,
                    "installed_version_label": p.installed_version_label,
                    "current_version_label": p.current_version_label,
                    "update_available": p.update_available,
                    "downgrade_available": getattr(p, "downgrade_available", False),
                    "hide_uninstall": getattr(p, "hide_uninstall", False),
                    "process_check": getattr(p, "process_check", "") or "",
                    "plugin_host": getattr(p, "plugin_host", None),
                    "plugin_host_label": getattr(p, "plugin_host_label", None),
                    "op": getattr(p, "op", None),
                }
                for p in pkgs
            ]
            _PKG_CACHE = result
            return result
        except Exception as e:
            msg = _format_http_error(e)
            logger.warning("Paketliste nicht ladbar: %s", msg)
            raise Exception(msg)

    def check_running_processes(self, names_csv: str) -> list[str]:
        """Lokale Prozesspruefung. Liefert Liste der gerade laufenden
        Prozessnamen die in `names_csv` (Komma-separiert) enthalten sind.
        `.exe` wird abgestrippt fuer den Vergleich, da tasklist beides liefert."""
        if not names_csv or not names_csv.strip():
            return []
        wanted = set()
        for n in names_csv.replace(";", ",").split(","):
            n = n.strip()
            if not n:
                continue
            if n.lower().endswith(".exe"):
                n = n[:-4]
            wanted.add(n.lower())
        if not wanted:
            return []
        try:
            import subprocess
            # tasklist /FO CSV /NH liefert: "name.exe","PID","Session",...
            r = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=8,
                creationflags=0x08000000,  # CREATE_NO_WINDOW
            )
            running = set()
            for line in r.stdout.splitlines():
                # erste Spalte = Name in quotes
                if not line.startswith('"'):
                    continue
                end = line.find('"', 1)
                if end <= 1:
                    continue
                pname = line[1:end]
                if pname.lower().endswith(".exe"):
                    pname = pname[:-4]
                running.add(pname.lower())
            return sorted(n for n in wanted if n in running)
        except Exception:
            return []

    def install_package(self, name: str) -> str:
        """Trigger install via proxy."""
        logger.info("Installieren: %s", name)
        try:
            msg = self._api.install_package(name)
            logger.info("Installieren %s: %s", name, msg)
            return msg
        except Exception as e:
            msg = _format_http_error(e)
            logger.warning("Installieren %s fehlgeschlagen: %s", name, msg)
            raise Exception(msg)

    def uninstall_package(self, name: str) -> str:
        """Trigger uninstall via proxy."""
        logger.info("Deinstallieren: %s", name)
        try:
            msg = self._api.uninstall_package(name)
            logger.info("Deinstallieren %s: %s", name, msg)
            return msg
        except Exception as e:
            msg = _format_http_error(e)
            logger.warning("Deinstallieren %s fehlgeschlagen: %s", name, msg)
            raise Exception(msg)

    def downgrade_package(self, name: str) -> str:
        """Trigger Downgrade auf die gepinnte Version via proxy."""
        logger.info("Versionswechsel: %s", name)
        try:
            msg = self._api.downgrade_package(name)
            logger.info("Versionswechsel %s: %s", name, msg)
            return msg
        except Exception as e:
            msg = _format_http_error(e)
            logger.warning("Versionswechsel %s fehlgeschlagen: %s", name, msg)
            raise Exception(msg)

    def get_messages(self) -> dict:
        """Mitteilungen dieses Benutzers (Tab 'Mitteilungen') + Zeitpunkt
        der zuletzt im Tab gesehenen Mitteilung (fuer den Zaehler)."""
        try:
            items = self._api.get_messages()
        except Exception:
            logger.exception("Mitteilungen nicht ladbar")
            items = None
        if items is not None:
            self._messages = {m.get("id"): m for m in items if isinstance(m, dict)}
        return {"items": items, "last_seen": _read_messages_seen()}

    def messages_seen(self):
        newest = max((str(m.get("fire_at") or "") for m in getattr(self, "_messages", {}).values()),
                     default="")
        if newest:
            _write_messages_seen(newest)

    def ack_message(self, occurrence_id: int) -> bool:
        ok = self._api.send_message_receipt(int(occurrence_id), "acked")
        logger.info("Mitteilung %s im Kiosk bestaetigt: %s", occurrence_id, ok)
        return ok

    def open_message_link(self, occurrence_id: int):
        m = getattr(self, "_messages", {}).get(int(occurrence_id)) or {}
        url = str(m.get("link_url") or "")
        if url.lower().startswith("https://"):
            import webbrowser
            webbrowser.open(url)

    def get_history(self) -> list[dict] | None:
        """Verlauf dieses Geraets (Tab 'Verlauf')."""
        try:
            return self._api.get_history()
        except Exception:
            logger.exception("Verlauf nicht ladbar")
            return None

    def get_queue(self) -> dict | None:
        """Warteschlange dieses Geraets (fuer das Polling im Fenster)."""
        try:
            return self._api.get_queue()
        except Exception:
            return None

    def cancel_queue_item(self, log_id: int) -> dict:
        """Eigenen wartenden Eintrag abbrechen. Returns {ok, message}."""
        try:
            ok, msg = self._api.cancel_queue_item(int(log_id))
            logger.info("Warteschlange abbrechen %s: ok=%s %s", log_id, ok, msg)
            return {"ok": ok, "message": msg}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def log_js(self, msg: str) -> None:
        """JS-Fehler aus dem Fenster ins Client-Log."""
        logger.warning("JS: %s", str(msg)[:500])

    def get_reinstall_url(self) -> str:
        """Optional reinstall URL aus Client-Config (default leer).

        Nur https://-Links: das Fenster oeffnet die URL ueber die Shell, ein
        anderes Schema (file://, search-ms:, …) koennte Programme starten."""
        try:
            from urllib.parse import urlparse
            cfg = self._api.get_client_config()
            url = str(cfg.get("reinstall_url", "") or "").strip()
            p = urlparse(url)
            if p.scheme.lower() != "https" or not p.netloc:
                return ""
            return url
        except Exception:
            return ""

    def list_workflows(self) -> list[dict]:
        """Kiosk-freigegebene Workflows fuer diesen Agent."""
        try:
            return self._api.list_workflows()
        except Exception:
            return []

    def start_workflow(self, workflow_id: int) -> dict:
        """Startet einen Workflow. Returns {ok, message, run_id}."""
        try:
            ok, msg, run_id = self._api.start_workflow(int(workflow_id))
            return {"ok": ok, "message": msg, "run_id": run_id}
        except Exception as e:
            return {"ok": False, "message": str(e), "run_id": None}

    def get_active_workflow_run(self) -> dict | None:
        """Aktiver Workflow-Run fuer diesen Agent."""
        try:
            return self._api.get_active_workflow_run()
        except Exception:
            return None


# ────────────────────────────────────────────────────── Window Management ─────

_main_window: webview.Window | None = None
_window_lock = threading.Lock()


def show_main_window(api_client: KioskApiClient, app_name: str = "Softshelf"):
    """Create or show the main package window. Thread-safe."""
    global _main_window

    with _window_lock:
        existing = _main_window
    if existing is not None:
        # Ausserhalb des Locks: show()/restore() laufen per Invoke auf dem
        # GUI-Thread, und _on_main_closed (GUI-Seite) braucht den Lock.
        # Kein `on_top = True/False` mehr — pywebview setzt TopMost direkt
        # aus diesem Thread und haelt dabei den GIL; laedt das Fenster
        # gerade, verklemmt sich der ganze Prozess (Tray + Fenster).
        try:
            existing.show()
            existing.restore()
            hwnd = diag.find_window(existing.title)
            if hwnd:
                diag.bring_to_front(hwnd)
            logger.info("Fenster nach vorne geholt")
            return
        except Exception:
            logger.exception("Fenster nach vorne holen fehlgeschlagen — neu erzeugen")
            with _window_lock:
                if _main_window is existing:
                    _main_window = None

    with _window_lock:
        if _main_window is not None:
            return  # parallel von einem anderen Klick erzeugt
        logger.info("Fenster erzeugen")
        html = _HTML.format(
            app_name=_h(app_name),
            version=_h(__version__),
        )
        js_api = PackageApi(api_client)
        _main_window = webview.create_window(
            app_name,
            html=html,
            js_api=js_api,
            width=480,
            height=620,
            min_size=(380, 440),
            resizable=True,
            text_select=False,
        )
        win = _main_window
        _main_window.events.closed += lambda: _on_main_closed(win)
        _main_window.events.shown += _on_main_shown


def _on_main_shown(window):
    """Fenster ist da: Handle fuer die Haenger-Erkennung registrieren."""
    hwnd = diag.find_window(window.title)
    if hwnd:
        diag.watch_window(hwnd, window.title)
    logger.info("Fenster angezeigt (hwnd=%s)", hex(hwnd) if hwnd else "?")


def _on_main_closed(win=None):
    global _main_window
    logger.info("Fenster geschlossen")
    with _window_lock:
        # Nur die eigene Referenz loeschen — der Handler eines alten, schon
        # ersetzten Fensters laeuft verzoegert in einem eigenen Thread.
        if win is None or _main_window is win:
            _main_window = None


def set_online_state(online: bool):
    """Update the online/offline state in the package window JS."""
    if _main_window is not None:
        try:
            _main_window.evaluate_js(
                f"if(typeof setOnlineState==='function')setOnlineState({'true' if online else 'false'})"
            )
        except Exception:
            pass


def refresh_messages():
    """Vom Tray: neue Mitteilung angekommen/bestaetigt → Tab neu laden."""
    if _main_window is not None:
        try:
            _main_window.evaluate_js("if(typeof loadMessages==='function')loadMessages()")
        except Exception:
            pass


def _messages_seen_path() -> str | None:
    d = diag.log_dir()
    return os.path.join(os.path.dirname(d), "messages_seen.txt") if d else None


def _read_messages_seen() -> str:
    try:
        p = _messages_seen_path()
        if p and os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                return f.read().strip()[:19]
    except Exception:
        pass
    return ""


def _write_messages_seen(ts: str):
    try:
        p = _messages_seen_path()
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(ts[:19])
    except Exception:
        pass


def destroy_main_window():
    """Close the main window if open."""
    global _main_window
    with _window_lock:
        if _main_window is not None:
            try:
                _main_window.destroy()
            except Exception:
                pass
            _main_window = None
