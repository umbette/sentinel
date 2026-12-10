import asyncio
import base64
import hmac
import ipaddress
import json
import logging
from pathlib import Path
import re
import time
import urllib.parse
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional
import aiohttp
from aiohttp import web
from src.config import Settings
from src.storage import StorageEngine
from src.device_resolver import DeviceResolver
from src.audit import NetworkAuditEngine
from src.offenders import OffendersAnalyticsEngine
from src.adguard_rules import AdGuardRuleManager, is_valid_client_ip, is_valid_hostname, quarantine_rule
from src.baseline import device_key_for
from src.health import HealthState, health as default_health
from src.report import build_report
from src.device_shield import (
    is_essential_companion_domain,
    add_runtime_allowlist_domain,
    get_all_shields,
    set_shield_status,
    export_shield_states,
)
from src.crypto_shield import (
    activate_sterile_chamber,
    deactivate_sterile_chamber,
    get_sterile_chamber_status,
    sterile_chamber_manager,
)
import tldextract

logger = logging.getLogger("sentinel.dashboard")

# Host header suffixes always accepted (local names). Anything else must be listed in
# dashboard.allowed_hosts: this defeats DNS-rebinding attacks from malicious web pages.
_LOCAL_HOST_SUFFIXES = (".home.arpa", ".local", ".lan", ".internal", ".localhost")
_STATS_CACHE_TTL_SEC = 5.0
_PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _host_without_port(host: str) -> str:
    h = (host or "").strip().lower()
    if h.startswith("["):
        return h[1:h.index("]")] if "]" in h else h
    if h.count(":") == 1:
        return h.split(":", 1)[0]
    return h


def is_allowed_dashboard_host(host: str, extra_allowed: Optional[List[str]] = None) -> bool:
    h = _host_without_port(host).rstrip(".")
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if h == "localhost" or h.endswith(_LOCAL_HOST_SUFFIXES):
        return True
    return h in {a.strip().lower().rstrip(".") for a in (extra_allowed or []) if a}

ACTIVE_SHIELDS_LIST = [
    {"id": "dynamic_pricing", "name": "Anti-Dynamic Pricing", "icon": "🛡️", "desc": "Blocco rincari voli e hotel da profilazione", "status": "ATTIVO"},
    {"id": "crypto_vault", "name": "Crypto & Web3 Vault", "icon": "🔐", "desc": "Integrità RPC, anti-drainer e de-offuscamento Punycode", "status": "ATTIVO"},
    {"id": "caregiver", "name": "Caregiver Anti-Phishing", "icon": "👵", "desc": "Protezione SMS fake Poste, SPID, INPS e banche", "status": "ATTIVO"},
    {"id": "smart_tv", "name": "Smart TV Stealth", "icon": "📺", "desc": "Silenziamento ACR, audio sampling Samsung/LG", "status": "ATTIVO"},
    {"id": "kids_bedtime", "name": "Kids Bedtime Blackout", "icon": "🌙", "desc": "Coprifuoco notturno DNS social e gaming", "status": "ATTIVO"},
    {"id": "maker_3dprinter", "name": "3D Printer & Maker IP Guard", "icon": "🖨️", "desc": "Silenziamento telemetrie cloud e log (Bambu, Creality, Anycubic)", "status": "ATTIVO"},
    {"id": "console_telemetry", "name": "Console Gaming Diagnostics", "icon": "🎮", "desc": "Silenziamento diagnostica e crash report (SysNAND safe)", "status": "ATTIVO"},
    {"id": "vacuum_privacy", "name": "Vacuum Camera & LiDAR", "icon": "🧹", "desc": "Blocco upload video e mappe planimetriche", "status": "ATTIVO"},
    {"id": "gaming_jitter", "name": "Gaming Jitter Optimizer", "icon": "⚡", "desc": "Silenziamento telemetrie launcher Steam/Epic", "status": "ATTIVO"},
    {"id": "smart_appliance", "name": "Smart Kitchen Appliance", "icon": "🍳", "desc": "Air fryer e frigoriferi protetti da ad-trackers", "status": "ATTIVO"},
    {"id": "camera_p2p", "name": "IP Camera P2P Isolation", "icon": "📷", "desc": "Chiusura tunnel e relay cloud vulnerabili", "status": "ATTIVO"},
    {"id": "youth_safeguard", "name": "Youth Safeguard", "icon": "🧒", "desc": "Anti-grooming, videochat anonime e deepfake AI", "status": "ATTIVO"},
    {"id": "car_telemetry", "name": "Automotive LexisNexis", "icon": "🚗", "desc": "Stop vendita dati guida a broker assicurativi", "status": "ATTIVO"},
    {"id": "badbox_malware", "name": "Badbox & TV Box C2", "icon": "📦", "desc": "Neutralizzazione malware preinstallato di fabbrica", "status": "ATTIVO"},
    {"id": "public_venue_guest", "name": "Public Venue & Guest Policy", "icon": "🍕", "desc": "Blocco cryptomining, P2P e ad-video ospiti; preserva POS e comande", "status": "ATTIVO"},
]

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="theme-color" content="#090d14">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
  <link rel="manifest" href="./manifest.json">
  <title>Sentinel Core • Local Cyber Defense Console</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23090d14'/%3E%3Cpath d='M32 10L14 18v14c0 12 7.8 22.8 18 26 10.2-3.2 18-14 18-26V18L32 10z' fill='none' stroke='%2300e599' stroke-width='4.5' stroke-linejoin='round'/%3E%3Cpath d='M24 32l6 6 12-13' fill='none' stroke='%2300e599' stroke-width='4.5' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #090d14;
      --card-bg: #101622;
      --card-border: #1e293b;
      --text-main: #f8fafc;
      --text-muted: #94a3b8;
      --emerald: #00e599;
      --accent-secondary: #00bfa5;
      --emerald-glow: rgba(0, 229, 153, 0.14);
      --indigo: #38bdf8;
      --indigo-glow: rgba(56, 189, 248, 0.14);
      --amber: #f59e0b;
      --rose: #f87171;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text-main);
      font-family: 'Plus Jakarta Sans', -apple-system, sans-serif;
      min-height: 100vh;
      padding: 24px;
      line-height: 1.5;
    }
    .container { max-width: 1320px; margin: 0 auto; }
    
    /* Top Bar */
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 28px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--card-border);
    }
    .logo-area { display: flex; align-items: center; gap: 14px; }
    .logo-icon {
      background: #0d121c;
      border: 1px solid rgba(0, 229, 153, 0.35);
      width: 48px;
      height: 48px;
      display: flex;
      align-items: center;
      justify-content: center;
      border-radius: 12px;
      box-shadow: 0 0 22px rgba(0, 229, 153, 0.25);
    }
    .logo-text h1 { font-size: 22px; font-weight: 800; letter-spacing: -0.5px; }
    .logo-text span { font-size: 13px; color: var(--text-muted); font-weight: 500; }
    .badge-status {
      display: flex;
      align-items: center;
      gap: 8px;
      background: var(--emerald-glow);
      border: 1px solid rgba(16, 185, 129, 0.4);
      color: var(--emerald);
      padding: 8px 16px;
      border-radius: 9999px;
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 0.5px;
    }
    .btn-scan {
      display: flex;
      align-items: center;
      gap: 8px;
      background: linear-gradient(135deg, rgba(16, 185, 129, 0.25) 0%, rgba(99, 102, 241, 0.25) 100%);
      border: 1px solid rgba(16, 185, 129, 0.5);
      color: #fff;
      padding: 8px 18px;
      border-radius: 9999px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
      transition: all 0.2s ease;
      box-shadow: 0 0 15px rgba(16, 185, 129, 0.2);
    }
    .btn-scan:hover {
      background: linear-gradient(135deg, rgba(16, 185, 129, 0.4) 0%, rgba(99, 102, 241, 0.4) 100%);
      transform: translateY(-1px);
      box-shadow: 0 0 20px rgba(16, 185, 129, 0.4);
    }
    .btn-scan:disabled {
      opacity: 0.6;
      cursor: not-allowed;
      transform: none;
    }
    .pulsing-dot {
      width: 8px;
      height: 8px;
      background: var(--emerald);
      border-radius: 50%;
      animation: pulse 1.8s infinite;
    }
    @keyframes pulse {
      0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7); }
      70% { box-shadow: 0 0 0 8px rgba(16, 185, 129, 0); }
      100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
    }

    /* Hero Metric Cards (Brave Shields & Pi-hole inspired) */
    .hero-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 18px;
      margin-bottom: 28px;
    }
    .metric-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 16px;
      padding: 22px;
      position: relative;
      overflow: hidden;
      transition: transform 0.2s, border-color 0.2s;
    }
    .metric-card:hover {
      transform: translateY(-2px);
      border-color: rgba(99, 102, 241, 0.4);
    }
    .metric-card .card-glow {
      position: absolute;
      top: -30px;
      right: -30px;
      width: 90px;
      height: 90px;
      border-radius: 50%;
      filter: blur(35px);
      pointer-events: none;
    }
    .glow-emerald { background: var(--emerald); opacity: 0.25; }
    .glow-indigo { background: var(--indigo); opacity: 0.25; }
    .glow-amber { background: var(--amber); opacity: 0.25; }
    .metric-title {
      font-size: 13px;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.8px;
      margin-bottom: 8px;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .metric-value {
      font-size: 38px;
      font-weight: 800;
      letter-spacing: -1px;
      font-family: 'JetBrains Mono', monospace;
      color: #ffffff;
      margin-bottom: 4px;
    }
    .metric-sub {
      font-size: 13px;
      color: var(--emerald);
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 4px;
    }

    /* Two-Column Layout */
    .main-grid {
      display: grid;
      grid-template-columns: 2fr 1.2fr;
      gap: 24px;
      margin-bottom: 28px;
    }
    @media (max-width: 960px) {
      .main-grid { grid-template-columns: 1fr; }
    }

    .panel {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 16px;
      padding: 24px;
    }
    .panel-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 18px;
    }
    .panel-title {
      font-size: 16px;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .panel-tag {
      font-size: 11px;
      padding: 4px 8px;
      background: var(--card-border);
      border-radius: 6px;
      color: var(--text-muted);
      font-family: 'JetBrains Mono', monospace;
    }

    /* Compact Interactive Shields Cockpit */
    .shields-controls {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 12px;
    }
    .filter-btn {
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid rgba(255, 255, 255, 0.08);
      color: var(--text-muted);
      border-radius: 6px;
      padding: 4px 10px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.2s;
    }
    .filter-btn.active, .filter-btn:hover {
      background: rgba(99, 102, 241, 0.25);
      border-color: var(--indigo);
      color: #fff;
    }
    .shields-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
      gap: 10px;
    }
    .shield-item {
      background: rgba(14, 19, 31, 0.7);
      border: 1px solid rgba(255, 255, 255, 0.07);
      border-radius: 10px;
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      cursor: pointer;
      transition: transform 0.15s, border-color 0.15s, background 0.15s;
      position: relative;
    }
    .shield-item:hover {
      background: rgba(26, 35, 51, 0.9);
      border-color: rgba(99, 102, 241, 0.5);
      transform: translateY(-2px);
    }
    .shield-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .shield-title-wrap {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .shield-icon { font-size: 18px; line-height: 1; }
    .shield-name { font-size: 12px; font-weight: 700; color: #f1f5f9; }
    .shield-meta p { font-size: 11px; color: var(--text-muted); line-height: 1.3; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .shield-badge-active {
      font-size: 9px;
      font-weight: 800;
      padding: 2px 6px;
      border-radius: 4px;
      background: rgba(16, 185, 129, 0.15);
      border: 1px solid rgba(16, 185, 129, 0.4);
      color: var(--emerald);
      letter-spacing: 0.5px;
    }
    .shield-badge-paused {
      font-size: 9px;
      font-weight: 800;
      padding: 2px 6px;
      border-radius: 4px;
      background: rgba(245, 158, 11, 0.15);
      border: 1px solid rgba(245, 158, 11, 0.4);
      color: var(--amber);
      letter-spacing: 0.5px;
    }
    .shield-badge-disabled {
      font-size: 9px;
      font-weight: 800;
      padding: 2px 6px;
      border-radius: 4px;
      background: rgba(244, 63, 94, 0.15);
      border: 1px solid rgba(244, 63, 94, 0.4);
      color: var(--rose);
      letter-spacing: 0.5px;
    }
    .shield-footer {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 10px;
      color: #64748b;
      margin-top: 2px;
      border-top: 1px solid rgba(255, 255, 255, 0.04);
      padding-top: 4px;
    }

    /* Top Blocked List with 1-Click Unbreak */
    .threat-list { list-style: none; }
    .threat-item {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 0;
      border-bottom: 1px solid rgba(255, 255, 255, 0.04);
      font-size: 13px;
    }
    .threat-item:last-child { border-bottom: none; }
    .threat-info {
      display: flex;
      flex-direction: column;
      max-width: 220px;
    }
    .threat-domain {
      font-family: 'JetBrains Mono', monospace;
      color: #e2e8f0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .threat-count-label {
      font-size: 11px;
      color: var(--text-muted);
    }
    .threat-actions {
      display: flex;
      gap: 6px;
      align-items: center;
    }

    /* Sleek Action Buttons */
    .btn-action {
      border: none;
      outline: none;
      cursor: pointer;
      font-size: 11px;
      font-weight: 700;
      padding: 5px 9px;
      border-radius: 6px;
      transition: all 0.15s ease-in-out;
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }
    .btn-unbreak {
      background: rgba(16, 185, 129, 0.15);
      border: 1px solid rgba(16, 185, 129, 0.4);
      color: var(--emerald);
    }
    .btn-unbreak:hover {
      background: rgba(16, 185, 129, 0.35);
      color: #ffffff;
    }
    .btn-report {
      background: rgba(99, 102, 241, 0.15);
      border: 1px solid rgba(99, 102, 241, 0.4);
      color: #a5b4fc;
    }
    .btn-report:hover {
      background: rgba(99, 102, 241, 0.35);
      color: #ffffff;
    }

    /* Modal Overlay (Zero-Knowledge Reporting) */
    .modal-overlay {
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(0, 0, 0, 0.78);
      backdrop-filter: blur(5px);
      display: flex;
      align-items: center;
      justify-content: center;
      z-index: 9999;
    }
    .modal-box {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 16px;
      width: 90%;
      max-width: 540px;
      padding: 24px;
      box-shadow: 0 12px 50px rgba(0,0,0,0.6);
    }
    .modal-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 16px;
    }
    .modal-header h3 { font-size: 16px; font-weight: 700; }
    .modal-close {
      background: transparent;
      border: none;
      color: var(--text-muted);
      font-size: 22px;
      cursor: pointer;
    }
    .zk-notice {
      background: rgba(99, 102, 241, 0.1);
      border: 1px solid rgba(99, 102, 241, 0.3);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 12px;
      color: #cbd5e1;
      margin-bottom: 16px;
      line-height: 1.45;
    }

    /* Protected Devices Leaderboard */
    .device-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 12px;
      background: rgba(255, 255, 255, 0.02);
      border-radius: 8px;
      margin-bottom: 8px;
    }
    .device-info { display: flex; align-items: center; gap: 10px; }
    .device-icon { font-size: 22px; }
    .device-name { font-size: 13px; font-weight: 700; }
    .device-ip { font-size: 11px; color: var(--text-muted); font-family: 'JetBrains Mono', monospace; }
    .device-badge {
      font-size: 11px;
      font-weight: 700;
      color: var(--emerald);
      background: var(--emerald-glow);
      padding: 3px 8px;
      border-radius: 6px;
    }

    /* Footer */
    footer {
      text-align: center;
      color: var(--text-muted);
      font-size: 12px;
      padding-top: 20px;
      border-top: 1px solid var(--card-border);
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="logo-area">
        <div class="logo-icon" title="Sentinel Core">
          <svg width="28" height="28" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M32 10L14 18v14c0 12 7.8 22.8 18 26 10.2-3.2 18-14 18-26V18L32 10z" stroke="#00e599" stroke-width="4.5" stroke-linejoin="round"/>
            <path d="M24 32l6 6 12-13" stroke="#00e599" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <div class="logo-text">
          <h1>Sentinel Core</h1>
          <span>Local DNS &amp; Network Defense &bull; Zero-Telemetry</span>
        </div>
      </div>
      <div style="display: flex; align-items: center; gap: 12px;">
        <button class="btn-scan" id="btnScan" onclick="triggerScan()">
          <span id="scanBtnIcon">🔍</span>
          <span id="scanBtnText">Scan on Demand</span>
        </button>
        <div class="badge-status">
          <div class="pulsing-dot"></div>
          <span id="systemStatus">VERIFICA IN CORSO</span>
        </div>
      </div>
    </header>

    <!-- Hero Numbers (Brave Shields Style) -->
    <div class="hero-grid">
      <div class="metric-card">
        <div class="card-glow glow-emerald"></div>
        <div class="metric-title">🛡️ Minacce & Tracker Bloccati</div>
        <div class="metric-value" id="blockedCount">---</div>
        <div class="metric-sub" id="blockedRatio">--% del traffico totale</div>
      </div>

      <div class="metric-card">
        <div class="card-glow glow-indigo"></div>
        <div class="metric-title">📊 Query DNS Protette</div>
        <div class="metric-value" id="totalQueries">---</div>
        <div class="metric-sub" id="avgLatency">Latenza media -- ms</div>
      </div>

      <div class="metric-card" title="Profili di comportamento per dispositivo: un dispositivo stabile che contatta una destinazione mai vista genera un avviso">
        <div class="card-glow glow-amber"></div>
        <div class="metric-title">🎯 Dispositivi a Profilo Stabile</div>
        <div class="metric-value" id="baselineStable">---</div>
        <div class="metric-sub" id="alertsSummary">-- avvisi inviati • -- anomalie scartate (7 gg)</div>
      </div>

      <div class="metric-card">
        <div class="card-glow glow-emerald"></div>
        <div class="metric-title">⚡ Scudi Ingegnerizzati Attivi</div>
        <div class="metric-value" id="shieldsRatio">15 / 15</div>
        <div class="metric-sub">Scudi abilitati sul totale</div>
      </div>
    </div>

    <!-- Main Content Grid -->
    <div class="main-grid">
      <!-- Left: 15 Active Shields Matrix -->
      <div class="panel">
        <div class="panel-header" style="flex-wrap: wrap; gap: 8px;">
          <div>
            <div class="panel-title">🛡️ Matrice degli Scudi Attivi</div>
            <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">Cockpit interattivo: clicca per attivare, mettere in pausa o esaminare i domini protetti</div>
          </div>
          <div class="panel-tag" id="shieldsTag">15 Scudi Hardware &amp; DNS</div>
        </div>

        <div class="shields-controls" id="shieldsFilters">
          <button class="filter-btn active" onclick="filterShields('ALL', this)">Tutti (15)</button>
          <button class="filter-btn" onclick="filterShields('PRIVACY', this)">🏠 Smart Home &amp; IoT</button>
          <button class="filter-btn" onclick="filterShields('MAKER', this)">🛠️ 3D Printing &amp; Maker</button>
          <button class="filter-btn" onclick="filterShields('GAMING', this)">🎮 Gaming &amp; Console</button>
          <button class="filter-btn" onclick="filterShields('FINANCE', this)">🔐 Finanza &amp; Phishing</button>
          <button class="filter-btn" onclick="filterShields('SHOPPING', this)">✈️ Prezzi Dinamici</button>
        </div>

        <div class="shields-grid" id="shieldsContainer">
          <!-- Populated by JS -->
        </div>
      </div>

      <!-- Right: Top Neutralized Threats & Unbreak Center -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">🚫 Top Minacce & Unbreak App</div>
          <div class="panel-tag">Zero-Knowledge Feedback</div>
        </div>
        <ul class="threat-list" id="threatList">
          <li class="threat-item"><span>Caricamento statistiche...</span></li>
        </ul>

        <!-- Fast Unbreak Input Form -->
        <div style="margin-top: 18px; padding-top: 14px; border-top: 1px solid rgba(255, 255, 255, 0.06);">
          <div style="font-size: 12px; font-weight: 700; color: #cbd5e1; margin-bottom: 8px; display: flex; align-items: center; justify-content: space-between;">
            <span>⚡ Risoluzione Rapida Companion App</span>
            <span style="font-size: 10px; background: rgba(16, 185, 129, 0.2); color: var(--emerald); padding: 2px 6px; border-radius: 4px;">Locale 1-Click</span>
          </div>
          <div style="display: flex; gap: 8px;">
            <input type="text" id="customUnbreakInput" placeholder="es. api-app.ww.ecouser.net" style="flex: 1; background: #07090e; border: 1px solid var(--card-border); border-radius: 8px; padding: 8px 12px; color: #fff; font-family: 'JetBrains Mono', monospace; font-size: 12px;" />
            <button class="btn-action btn-unbreak" onclick="unbreakCustomDomain()" style="padding: 8px 14px;">🔓 Sblocca</button>
          </div>
          <div id="unbreakToast" style="margin-top: 8px; font-size: 11px; color: var(--emerald); display: none;"></div>
        </div>
      </div>
    </div>

    <!-- Offenders Analytics Panel (Hall of Shame) -->
    <div class="panel" style="margin-bottom: 28px;">
      <div class="panel-header" style="flex-wrap: wrap; gap: 10px;">
        <div>
          <div class="panel-title">🏆 Hall of Shame • Top Threat & Tracking Offenders</div>
          <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;" id="offendersSummaryText">Analisi dei vettori di tracciamento ed esfiltrazione dati</div>
        </div>
        <div style="display: flex; gap: 6px;" id="offenderTabs">
          <button class="btn-action" id="tabBrand" onclick="switchOffenderTab('brand')" style="background: rgba(99, 102, 241, 0.3); border-color: var(--indigo); color: #fff; padding: 5px 12px; font-size: 12px;">🏷️ Per Marca</button>
          <button class="btn-action" id="tabDevice" onclick="switchOffenderTab('device')" style="background: rgba(255, 255, 255, 0.05); color: #94a3b8; padding: 5px 12px; font-size: 12px;">📱 Per Dispositivo</button>
          <button class="btn-action" id="tabCategory" onclick="switchOffenderTab('category')" style="background: rgba(255, 255, 255, 0.05); color: #94a3b8; padding: 5px 12px; font-size: 12px;">🛡️ Per Categoria</button>
          <button class="btn-action" id="tabGeography" onclick="switchOffenderTab('geography')" style="background: rgba(255, 255, 255, 0.05); color: #94a3b8; padding: 5px 12px; font-size: 12px;">🌍 Per Geografia</button>
        </div>
      </div>
      <div id="offendersList" style="display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px; margin-top: 14px;">
        <!-- Populated by JS -->
      </div>
    </div>

    <!-- Bottom: Device Leaderboard -->
    <div class="panel" style="margin-bottom: 28px;">
      <div class="panel-header">
        <div class="panel-title">🔌 Dispositivi Protetti della Rete</div>
        <div class="panel-tag" id="deviceCountTag">Categorizzazione Intelligente</div>
      </div>
      <div id="deviceList" style="display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px;">
        <!-- Populated by JS -->
      </div>
    </div>

    <!-- Per-device privacy report -->
    <div class="panel" style="margin-bottom: 28px;">
      <div class="panel-header">
        <div class="panel-title">🔎 Report Privacy per Dispositivo (7 giorni)</div>
        <button class="btn-action" id="btnSendReport" title="Invia ora il report settimanale a Home Assistant" style="padding: 4px 10px; font-size: 11px;">📨 Invia report</button>
      </div>
      <div id="reportSummary" style="font-size: 12px; color: var(--text-muted); margin-bottom: 10px;">Caricamento...</div>
      <div id="reportDevices" style="display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px;"></div>
      <div id="reportFindings" style="margin-top: 12px; font-size: 12px;"></div>
    </div>

    <!-- Security Audit & Access Intrusion Agents Panel -->
    <div class="panel" style="margin-bottom: 28px;">
      <div class="panel-header" style="flex-wrap: wrap; gap: 10px;">
        <div>
          <div class="panel-title">🛰️ Agenti Autonomi • Audit Sicurezza &amp; Log Accessi</div>
          <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;" id="agentsSummaryText">Verifica periodica postura rete, porte, Layer-2 ARP e log intrusioni</div>
        </div>
        <div style="display: flex; gap: 8px; align-items: center;">
          <span class="panel-tag" id="agentsScoreBadge">Audit --/100</span>
          <span class="panel-tag" id="agentsAccessBadge">Accessi 24h: 0</span>
        </div>
      </div>
      <div id="agentsSourcesRow" style="display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px;"></div>
      <div id="accessEventsList" style="display: flex; flex-direction: column; gap: 8px;">
        <div style="font-size: 12px; color: var(--text-muted);">Caricamento stato agenti...</div>
      </div>
    </div>

    <footer>
      Sentinel Core v0.4.1 • Zero-Data Local-First Architecture • Nessuna telemetria cloud centrale
    </footer>
  </div>

  <!-- Zero-Knowledge Community Reporting Modal -->
  <div id="reportModal" class="modal-overlay" style="display: none;">
    <div class="modal-box">
      <div class="modal-header">
        <h3>📢 Condividi Fix con la Community</h3>
        <button class="modal-close" onclick="closeReportModal()">&times;</button>
      </div>
      <div class="modal-body">
        <div class="zk-notice">
          <strong>🔒 Garanzia Zero-Knowledge:</strong> Sentinel non raccoglie né invia alcun dato a server centrali. Nessun indirizzo IP, identificativo MAC, timestamp o informazione personale è inclusa. Questa operazione prepara una segnalazione open source su GitHub sotto il tuo pieno controllo.
        </div>
        <div style="margin-bottom: 12px;">
          <label style="font-size: 12px; color: var(--text-muted); display: block; margin-bottom: 4px;">Dominio di Controllo Sbloccato:</label>
          <input type="text" id="reportDomain" readonly style="width: 100%; background: #07090e; border: 1px solid var(--card-border); border-radius: 8px; padding: 8px 12px; color: #fff; font-family: 'JetBrains Mono', monospace; font-size: 13px;" />
        </div>
        <div style="margin-bottom: 12px;">
          <label style="font-size: 12px; color: var(--text-muted); display: block; margin-bottom: 4px;">Dispositivo o App Interessata:</label>
          <select id="reportDeviceCategory" style="width: 100%; background: #07090e; border: 1px solid var(--card-border); border-radius: 8px; padding: 8px 12px; color: #fff; font-size: 13px;">
            <option value="Robot Aspirapolvere (Ecovacs, Roborock, Dreame)">Robot Aspirapolvere (Ecovacs, Roborock, Dreame)</option>
            <option value="Stampante 3D (Bambu Lab, Prusa)">Stampante 3D (Bambu Lab, Prusa)</option>
            <option value="Smart Kitchen / Friggitrice (Cosori, VeSync, Xiaomi)">Smart Kitchen / Friggitrice (Cosori, VeSync, Xiaomi)</option>
            <option value="Auto Connessa / Companion App (Tesla, BMW, Ford)">Auto Connessa / Companion App (Tesla, BMW, Ford)</option>
            <option value="Smart Home Relay / Hub (Shelly, Tuya, Sonoff)">Smart Home Relay / Hub (Shelly, Tuya, Sonoff)</option>
            <option value="Smart TV (Samsung, LG, Sony)">Smart TV (Samsung, LG, Sony)</option>
            <option value="Altro Dispositivo IoT">Altro Dispositivo IoT</option>
          </select>
        </div>
        <div style="margin-bottom: 16px;">
          <label style="font-size: 12px; color: var(--text-muted); display: block; margin-bottom: 4px;">Dettagli sul problema risolto (opzionale):</label>
          <input type="text" id="reportNotes" placeholder="Es. L'app Ecovacs Home non si connetteva da rete cellulare; sbloccando questo dominio si è risolto." style="width: 100%; background: #07090e; border: 1px solid var(--card-border); border-radius: 8px; padding: 8px 12px; color: #fff; font-size: 12px;" />
        </div>
        <div style="display: flex; gap: 10px; justify-content: flex-end;">
          <button class="btn-action" onclick="closeReportModal()" style="background: rgba(255,255,255,0.08); color: #ccc; padding: 8px 14px;">Annulla</button>
          <button class="btn-action btn-unbreak" onclick="submitReportModal()" style="padding: 8px 14px;">🚀 Crea Issue Anonima su GitHub</button>
        </div>
      </div>
    </div>
  </div>

  <!-- Scan on Demand Modal -->
  <div id="scanModal" class="modal-overlay" style="display: none;">
    <div class="modal-box" style="max-width: 780px;">
      <div class="modal-header">
        <div style="display: flex; align-items: center; gap: 10px;">
          <span style="font-size: 26px;">🛡️</span>
          <div>
            <h3>Audit Sicurezza & Vulnerabilità Rete</h3>
            <span style="font-size: 12px; color: var(--text-muted);">Scansione Wi-Fi, UPnP Leak, Threat Hunting e Integrità DNS</span>
          </div>
        </div>
        <button class="modal-close" onclick="closeScanModal()">&times;</button>
      </div>
      <div class="modal-body">
        <div id="scanLoading" style="display: none; text-align: center; padding: 40px 20px;">
          <div class="pulsing-dot" style="width: 22px; height: 22px; margin: 0 auto 16px;"></div>
          <h4 style="font-size: 16px; margin-bottom: 6px;">Scansione di rete in corso...</h4>
          <p style="font-size: 12px; color: var(--text-muted);">Audit dispositivi Wi-Fi, controllo porte IoT esposte, backtracking storico minacce e leak test DNS.</p>
        </div>

        <div id="scanResult">
          <!-- Populated by JS -->
        </div>
      </div>
    </div>
  </div>

  <!-- Interactive Shield Detail & Control Modal -->
  <div id="shieldDetailModal" class="modal-overlay" style="display: none;">
    <div class="modal-box" style="max-width: 580px;">
      <div class="modal-header">
        <div style="display: flex; align-items: center; gap: 12px;">
          <span id="modalShieldIcon" style="font-size: 32px;">🛡️</span>
          <div>
            <h3 id="modalShieldName" style="font-size: 17px; font-weight: 800;">Nome Scudo</h3>
            <span id="modalShieldCategory" class="panel-tag" style="font-size: 10px;">CATEGORIA</span>
          </div>
        </div>
        <button class="modal-close" onclick="closeShieldModal()">&times;</button>
      </div>
      <div class="modal-body">
        <p id="modalShieldDesc" style="font-size: 13px; color: #cbd5e1; margin-bottom: 16px; line-height: 1.5;"></p>
        
        <div style="background: rgba(14, 19, 31, 0.7); border: 1px solid var(--card-border); border-radius: 12px; padding: 14px; margin-bottom: 18px;">
          <div style="font-size: 11px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">Stato Operativo dello Scudo</div>
          <div style="display: flex; align-items: center; justify-content: space-between;">
            <div id="modalShieldCurrentStatus" style="font-size: 14px; font-weight: 700; display: flex; align-items: center; gap: 6px;">
              ● ATTIVO
            </div>
            <div id="modalShieldPauseTimer" style="font-size: 12px; color: var(--amber); font-weight: 600;"></div>
          </div>
        </div>

        <div style="margin-bottom: 18px;">
          <div style="font-size: 12px; font-weight: 700; color: #f1f5f9; margin-bottom: 10px;">Azioni di Controllo Rapido</div>
          <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px;">
            <button id="btnStateActive" class="btn-action" onclick="applyShieldState('ACTIVE')" style="background: rgba(16, 185, 129, 0.2); border: 1px solid var(--emerald); color: var(--emerald); padding: 8px; font-size: 12px; font-weight: 700; justify-content: center;">🟢 Attivo</button>
            <button id="btnStatePause" class="btn-action" onclick="applyShieldState('PAUSED_1H')" style="background: rgba(245, 158, 11, 0.15); border: 1px solid var(--amber); color: var(--amber); padding: 8px; font-size: 12px; font-weight: 700; justify-content: center;">⏱️ Pausa 1 Ora</button>
            <button id="btnStateDisable" class="btn-action" onclick="applyShieldState('DISABLED')" style="background: rgba(244, 63, 94, 0.15); border: 1px solid var(--rose); color: var(--rose); padding: 8px; font-size: 12px; font-weight: 700; justify-content: center;">⚪ Disattiva</button>
          </div>
        </div>

        <div>
          <div style="font-size: 12px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">Domini &amp; Firme Filtrate (Campione Deterministico)</div>
          <div id="modalShieldDomains" style="display: flex; flex-wrap: wrap; gap: 6px;">
            <!-- Domain tags populated by JS -->
          </div>
        </div>
      </div>
    </div>
  </div>

  <script>
    let currentShieldsData = [];
    let activeFilter = 'ALL';
    let activeModalShieldId = null;
    // API key: taken once from ?api_key=..., kept in this browser and removed from the URL
    // (so it does not linger in history or bookmarks); asked for on the first 401.
    const _KEY_STORE = 'sentinel_api_key';
    let _dashApiKey = '';
    try {
      const params = new URLSearchParams(window.location.search);
      const fromUrl = params.get('api_key');
      if (fromUrl) {
        localStorage.setItem(_KEY_STORE, fromUrl);
        params.delete('api_key');
        const qs = params.toString();
        history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : '') + window.location.hash);
      }
      _dashApiKey = localStorage.getItem(_KEY_STORE) || '';
    } catch (e) {
      _dashApiKey = new URLSearchParams(window.location.search).get('api_key') || '';
    }
    let _keyPrompt = null;
    let _keyDeclined = false;

    function askApiKey() {
      if (_keyDeclined) return Promise.resolve('');
      if (!_keyPrompt) {
        _keyPrompt = Promise.resolve().then(() => {
          const k = (window.prompt('Chiave API della dashboard Sentinel:') || '').trim();
          if (k) {
            _dashApiKey = k;
            try { localStorage.setItem(_KEY_STORE, k); } catch (e) {}
          } else {
            _keyDeclined = true;  // cancelled: do not nag on every refresh until reload
          }
          return k;
        }).finally(() => { setTimeout(() => { _keyPrompt = null; }, 1000); });
      }
      return _keyPrompt;
    }

    function escHtml(v) {
      return String(v ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }

    async function apiFetch(relPath, opts = {}, retried = false) {
      const clean = relPath.startsWith('./') ? relPath : ('./' + relPath.replace(/^[/]+/, ''));
      const headers = Object.assign({}, opts.headers || {});
      if (_dashApiKey) headers['X-API-Key'] = _dashApiKey;
      const res = await fetch(clean, Object.assign({}, opts, { headers }));
      if (res.status === 401 && !retried) {
        const k = await askApiKey();
        if (k) return apiFetch(relPath, opts, true);
      }
      return res;
    }

    async function updateDashboard() {
      try {
        const resp = await apiFetch('./api/stats');
        if (!resp.ok) return;
        const data = await resp.json();

        // Animate numbers
        document.getElementById('blockedCount').innerText = Number(data.blocked_queries).toLocaleString();
        document.getElementById('totalQueries').innerText = Number(data.dns_queries).toLocaleString();
        document.getElementById('blockedRatio').innerText = data.blocked_percentage + '% del traffico totale';
        const bl = data.baseline || {};
        document.getElementById('baselineStable').innerText = (bl.stable || 0) + ' / ' + (bl.total || 0);
        const al = data.alerts_7d || {};
        document.getElementById('alertsSummary').innerText =
          (al.notified || 0) + ' avvisi inviati • ' + (al.dismissed || 0) + ' anomalie scartate (7 gg)';
        document.getElementById('avgLatency').innerText =
          data.avg_processing_ms != null ? 'Latenza media ' + data.avg_processing_ms + ' ms' : 'Latenza media n/d';
        document.getElementById('systemStatus').innerText = data.system_status || 'STATO SCONOSCIUTO';
        document.getElementById('shieldsRatio').innerText = data.shields_active + ' / ' + data.shields_total;

        currentShieldsData = data.shields || [];
        renderShieldsGrid(currentShieldsData);
        if (activeModalShieldId) {
          openShieldModal(activeModalShieldId);
        } else {
          const urlParams = new URLSearchParams(window.location.search);
          if (urlParams.get('shield')) {
            openShieldModal(urlParams.get('shield'));
          }
        }

        // Populate Top Blocked with 1-Click Unbreak & Report buttons (XSS-safe data attributes)
        const threatListEl = document.getElementById('threatList');
        if (data.top_blocked && data.top_blocked.length > 0) {
          threatListEl.innerHTML = data.top_blocked.map(t => {
            const domEsc = escHtml(t.domain);
            return `
            <li class="threat-item">
              <div class="threat-info">
                <span class="threat-domain" title="${domEsc}">${domEsc}</span>
                <span class="threat-count-label">${Number(t.count).toLocaleString()} blocchi</span>
              </div>
              <div class="threat-actions">
                <button class="btn-action btn-unbreak" data-domain="${domEsc}" title="Sblocca localmente questo dominio per ripristinare l'app">🔓 Sblocca</button>
                <button class="btn-action btn-report" data-domain="${domEsc}" title="Segnala alla community su GitHub in modo 100% anonimo">📢 Segnala</button>
              </div>
            </li>`;
          }).join('');
          threatListEl.querySelectorAll('.btn-unbreak').forEach(btn =>
            btn.addEventListener('click', () => unbreakDomain(btn.dataset.domain))
          );
          threatListEl.querySelectorAll('.btn-report').forEach(btn =>
            btn.addEventListener('click', () => openReportModal(btn.dataset.domain))
          );
        } else {
          threatListEl.innerHTML = '<li class="threat-item"><span style="font-size:12px; color: var(--text-muted);">Nessun tracker o dominio bloccato rilevato al momento.</span></li>';
        }

        // Populate Devices with Admission Control Badges (honest real state + XSS-safe bindings)
        const devListEl = document.getElementById('deviceList');
        if (data.devices && data.devices.length > 0) {
          document.getElementById('deviceCountTag').innerText = data.devices.length + ' Dispositivi Sorvegliati';
          devListEl.innerHTML = data.devices.map(d => {
            const status = d.approval_status || 'APPROVED';
            const ipEsc = escHtml(d.ip);
            let badgeHtml = '';
            if (status === 'PENDING') {
              badgeHtml = `
                <div style="display: flex; align-items: center; gap: 6px;">
                  <span style="background: rgba(245, 158, 11, 0.15); border: 1px solid rgba(245, 158, 11, 0.4); color: #f59e0b; font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 6px;">IN ATTESA</span>
                  <button class="btn-action btn-approve-dev" data-ip="${ipEsc}" title="Autorizza dispositivo" style="background: #10b981; color: #fff; padding: 3px 8px; font-size: 11px;">✅ Approva</button>
                  <button class="btn-action btn-block-dev" data-ip="${ipEsc}" title="Quarantena DNS: AdGuard non risolve più alcun nome per questo dispositivo (le connessioni dirette a IP restano possibili)" style="background: #f43f5e; color: #fff; padding: 3px 8px; font-size: 11px;">⛔ Isola</button>
                </div>
              `;
            } else if (status === 'BLOCKED') {
              badgeHtml = `
                <div style="display: flex; align-items: center; gap: 6px;">
                  <span style="background: rgba(244, 63, 94, 0.15); border: 1px solid rgba(244, 63, 94, 0.4); color: #f43f5e; font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 6px;">QUARANTENA DNS</span>
                  <button class="btn-action btn-approve-dev" data-ip="${ipEsc}" title="Sblocca dispositivo" style="background: rgba(255,255,255,0.08); color: #fff; padding: 3px 8px; font-size: 11px;">🔓 Sblocca</button>
                </div>
              `;
            } else {
              badgeHtml = `<span class="device-badge">PROTETTO</span>`;
            }

            const bl = d.baseline || null;
            let baselineTxt = '';
            if (bl && bl.status === 'STABLE') {
              baselineTxt = `🎯 profilo stabile · ${Number(bl.domains)} destinazioni note`;
            } else if (bl && bl.status === 'LEARNING') {
              baselineTxt = `📈 apprendimento · ${Number(bl.domains)} destinazioni · ${Number(bl.learning_days_left)} gg rimasti`;
            } else if (bl && bl.status === 'DYNAMIC') {
              baselineTxt = `🔀 traffico vario (${Number(bl.domains)}+ destinazioni) · non profilato`;
            }

            return `
              <div class="device-item">
                <div class="device-info">
                  <span class="device-icon">${escHtml(d.icon || '🔌')}</span>
                  <div>
                    <div class="device-name">${escHtml(d.name)}</div>
                    <div class="device-ip">${ipEsc}</div>
                    ${baselineTxt ? `<div class="device-ip" style="opacity: 0.75;">${escHtml(baselineTxt)}</div>` : ''}
                  </div>
                </div>
                ${badgeHtml}
              </div>
            `;
          }).join('');
          devListEl.querySelectorAll('.btn-approve-dev').forEach(btn =>
            btn.addEventListener('click', () => approveDevice(btn.dataset.ip))
          );
          devListEl.querySelectorAll('.btn-block-dev').forEach(btn =>
            btn.addEventListener('click', () => quarantineDevice(btn.dataset.ip))
          );
        } else {
          document.getElementById('deviceCountTag').innerText = '0 Dispositivi Sorvegliati';
          devListEl.innerHTML = '<div class="device-item"><span style="font-size:12px; color: var(--text-muted);">Nessun dispositivo registrato finora. Avvia Scan on Demand o attendi traffico DNS.</span></div>';
        }
      } catch (err) {
        console.error("Dashboard fetch error:", err);
      }
    }

    function renderShieldsGrid(shields) {
      const container = document.getElementById('shieldsContainer');
      if (!container || !shields) return;

      const filtered = shields.filter(s => {
        if (activeFilter === 'ALL') return true;
        if (activeFilter === 'PRIVACY') return ['HOME_APPLIANCE', 'SECURITY_CAM'].includes(s.category);
        if (activeFilter === 'MAKER') return ['MAKER_IOT'].includes(s.category);
        if (activeFilter === 'GAMING') return ['GAMING_CONSOLE', 'GAMING_PC'].includes(s.category);
        if (activeFilter === 'FINANCE') return ['FINANCE_CRYPTO', 'PHISHING_SAFETY', 'MALWARE_C2'].includes(s.category);
        if (activeFilter === 'SHOPPING') return ['SHOPPING_TRAVEL', 'FAMILY_YOUTH', 'CONNECTED_CAR'].includes(s.category);
        return true;
      });

      container.innerHTML = filtered.map(s => {
        const status = s.status || 'ACTIVE';
        let badgeHtml = '<span class="shield-badge-active">● ATTIVO</span>';
        if (status === 'PAUSED_1H') {
          const min = s.remaining_pause_sec ? Math.ceil(s.remaining_pause_sec / 60) : 60;
          badgeHtml = `<span class="shield-badge-paused">⏱️ PAUSA ${min}m</span>`;
        } else if (status === 'DISABLED') {
          badgeHtml = '<span class="shield-badge-disabled">○ DISATTIVO</span>';
        }

        return `
          <div class="shield-item" onclick="openShieldModal('${s.id}')">
            <div class="shield-header">
              <div class="shield-title-wrap">
                <span class="shield-icon">${s.icon}</span>
                <span class="shield-name">${s.name}</span>
              </div>
              ${badgeHtml}
            </div>
            <div class="shield-meta">
              <p>${s.desc}</p>
            </div>
            <div class="shield-footer">
              <span>${s.domains_sample ? s.domains_sample.length + ' domini monitorati' : 'Regola deterministica'}</span>
              <span style="color: var(--indigo); font-weight: 600;">Gestisci &rarr;</span>
            </div>
          </div>
        `;
      }).join('');
    }

    function filterShields(filter, btn) {
      activeFilter = filter;
      document.querySelectorAll('#shieldsFilters .filter-btn').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      renderShieldsGrid(currentShieldsData);
    }

    function openShieldModal(shieldId) {
      const shield = (currentShieldsData || []).find(s => s.id === shieldId);
      if (!shield) return;
      activeModalShieldId = shieldId;

      document.getElementById('modalShieldIcon').innerText = shield.icon;
      document.getElementById('modalShieldName').innerText = shield.name;
      document.getElementById('modalShieldCategory').innerText = shield.category || 'SICUREZZA';
      document.getElementById('modalShieldDesc').innerText = shield.desc;

      const status = shield.status || 'ACTIVE';
      const statusEl = document.getElementById('modalShieldCurrentStatus');
      const timerEl = document.getElementById('modalShieldPauseTimer');

      if (status === 'ACTIVE') {
        statusEl.innerHTML = '<span style="color: var(--emerald);">● ATTIVO (Protezione Continua)</span>';
        timerEl.innerText = '';
      } else if (status === 'PAUSED_1H') {
        const min = shield.remaining_pause_sec ? Math.ceil(shield.remaining_pause_sec / 60) : 60;
        statusEl.innerHTML = '<span style="color: var(--amber);">⏱️ IN PAUSA TEMPORANEA</span>';
        timerEl.innerText = `Ripristino automatico tra ${min} minuti`;
      } else {
        statusEl.innerHTML = '<span style="color: var(--rose);">○ DISATTIVATO MANUALMENTE</span>';
        timerEl.innerText = '';
      }

      const domEl = document.getElementById('modalShieldDomains');
      const sample = shield.domains_sample || [];
      if (sample.length > 0) {
        domEl.innerHTML = sample.map(d => `
          <span style="background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.1); border-radius: 6px; padding: 3px 8px; font-family: 'JetBrains Mono', monospace; font-size: 11px; color: #cbd5e1;">${escHtml(d)}</span>
        `).join('');
      } else {
        domEl.innerHTML = '<span style="font-size: 11px; color: var(--text-muted);">Tutti i domini della categoria bloccati a livello trie locale.</span>';
      }

      document.getElementById('shieldDetailModal').style.display = 'flex';
    }

    function closeShieldModal() {
      document.getElementById('shieldDetailModal').style.display = 'none';
      activeModalShieldId = null;
    }

    async function applyShieldState(newStatus) {
      if (!activeModalShieldId) return;
      try {
        const resp = await apiFetch('./api/shields/toggle', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: activeModalShieldId, status: newStatus })
        });
        const data = await resp.json();
        if (resp.ok && data.status === 'success') {
          showToast(`Scudo aggiornato: stato impostato su ${newStatus}`);
          await updateDashboard();
          if (activeModalShieldId) openShieldModal(activeModalShieldId);
        } else {
          alert("Errore nell'aggiornamento dello scudo: " + (data.message || 'Errore'));
        }
      } catch (err) {
        alert("Errore di connessione: " + err);
      }
    }

    async function unbreakDomain(domain) {
      if (!domain) return;
      try {
        const resp = await apiFetch('./api/unbreak', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain: domain })
        });
        const data = await resp.json();
        if (resp.ok && data.status === 'success') {
          showToast(`🔓 Sbloccato: ${domain} (regola @@||${domain}^ attiva su AdGuard)`);
          updateDashboard();
        } else {
          alert("Errore nello sblocco: " + (data.message || "Errore sconosciuto"));
        }
      } catch (e) {
        alert("Errore di connessione durante lo sblocco: " + e);
      }
    }

    async function unbreakCustomDomain() {
      const input = document.getElementById('customUnbreakInput');
      const dom = (input.value || '').trim();
      if (!dom) return;
      await unbreakDomain(dom);
      input.value = '';
    }

    function showToast(msg) {
      const toast = document.getElementById('unbreakToast');
      if (toast) {
        toast.innerText = msg;
        toast.style.display = 'block';
        setTimeout(() => { toast.style.display = 'none'; }, 5000);
      }
    }

    function openReportModal(domain) {
      document.getElementById('reportDomain').value = domain;
      document.getElementById('reportModal').style.display = 'flex';
    }

    function closeReportModal() {
      document.getElementById('reportModal').style.display = 'none';
    }

    async function submitReportModal() {
      const domain = document.getElementById('reportDomain').value;
      const devCat = document.getElementById('reportDeviceCategory').value;
      const notes = document.getElementById('reportNotes').value;
      
      try {
        const resp = await apiFetch('./api/report_unbreak', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            domain: domain,
            device_name: devCat,
            device_category: devCat,
            notes: notes
          })
        });
        const data = await resp.json();
        if (resp.ok && data.github_issue_url) {
          window.open(data.github_issue_url, '_blank');
          closeReportModal();
        } else {
          alert("Errore nella preparazione del report: " + (data.message || ""));
        }
      } catch (e) {
        alert("Errore di rete durante la segnalazione: " + e);
      }
    }

    function closeScanModal() {
      document.getElementById('scanModal').style.display = 'none';
    }

    async function triggerScan() {
      const modal = document.getElementById('scanModal');
      const loading = document.getElementById('scanLoading');
      const resultEl = document.getElementById('scanResult');
      const btn = document.getElementById('btnScan');
      const btnText = document.getElementById('scanBtnText');

      modal.style.display = 'flex';
      loading.style.display = 'block';
      resultEl.innerHTML = '';
      btn.disabled = true;
      btnText.innerText = 'Scansione...';

      try {
        const resp = await apiFetch('./api/scan', { method: 'POST' });
        const report = await resp.json();
        loading.style.display = 'none';
        renderScanReport(report);
      } catch (e) {
        loading.style.display = 'none';
        resultEl.innerHTML = `<div style="color: #f43f5e; padding: 20px; text-align: center;">Errore durante la scansione: ${escHtml(e)}</div>`;
      } finally {
        btn.disabled = false;
        btnText.innerText = 'Scan on Demand';
      }
    }

    function renderScanReport(rep) {
      const resultEl = document.getElementById('scanResult');
      const scoreColor = rep.status_color || '#10b981';
      
      const recsHtml = (rep.recommendations || []).map(r => `
        <li style="padding: 6px 0; border-bottom: 1px solid rgba(255,255,255,0.05); font-size: 12px; color: #cbd5e1;">${escHtml(r)}</li>
      `).join('');

      const exposuresCount = rep.vulnerabilities_audit ? rep.vulnerabilities_audit.open_ports_count : 0;
      const threatsCount = rep.threats_audit ? rep.threats_audit.threats_found : 0;
      const devTotal = rep.devices_audit ? rep.devices_audit.total_devices : 0;
      const dnsHealthy = rep.dns_audit ? rep.dns_audit.dns_healthy : true;
      const dnsLatency = rep.dns_audit && rep.dns_audit.latency_ms != null ? rep.dns_audit.latency_ms : 'n/d';
      const dnsSecBadge = rep.dns_audit && rep.dns_audit.dnssec_enabled ? ' • DNSSEC OK' : '';
      const dnsRecBadge = rep.dns_audit && rep.dns_audit.recursive_upstream ? ' • Unbound' : '';

      resultEl.innerHTML = `
        <div style="display: flex; align-items: center; justify-content: space-between; background: rgba(255,255,255,0.02); border: 1px solid var(--card-border); border-radius: 12px; padding: 18px; margin-bottom: 20px;">
          <div>
            <div style="font-size: 12px; color: var(--text-muted); text-transform: uppercase; font-weight: 700; letter-spacing: 0.5px;">Network Health Score</div>
            <div style="font-size: 24px; font-weight: 800; color: ${scoreColor}; margin-top: 2px;">${escHtml(rep.status_text || 'MASSIMA SICUREZZA')}</div>
          </div>
          <div style="background: ${scoreColor}22; border: 2px solid ${scoreColor}; color: ${scoreColor}; width: 64px; height: 64px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 20px; font-weight: 800;">
            ${Number(rep.health_score || 0)}/100
          </div>
        </div>

        <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin-bottom: 20px;">
          <div style="background: #07090e; border: 1px solid var(--card-border); border-radius: 10px; padding: 12px;">
            <div style="font-size: 11px; color: var(--text-muted);">📡 Dispositivi Wi-Fi & LAN</div>
            <div style="font-size: 16px; font-weight: 700; margin-top: 4px;">${Number(devTotal)} Nodi Connessi</div>
            <div style="font-size: 11px; color: var(--emerald); margin-top: 2px;">Tutti catalogati con scudi attivi</div>
          </div>
          <div style="background: #07090e; border: 1px solid var(--card-border); border-radius: 10px; padding: 12px;">
            <div style="font-size: 11px; color: var(--text-muted);">🔓 Audit Porte & UPnP</div>
            <div style="font-size: 16px; font-weight: 700; margin-top: 4px; color: ${exposuresCount > 0 ? '#f59e0b' : '#10b981'};">${Number(exposuresCount)} Porte Rilevate</div>
            <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">${rep.vulnerabilities_audit && rep.vulnerabilities_audit.upnp_detected ? '⚠️ UPnP attivo sul router' : 'Nessuna esposizione critica'}</div>
          </div>
          <div style="background: #07090e; border: 1px solid var(--card-border); border-radius: 10px; padding: 12px;">
            <div style="font-size: 11px; color: var(--text-muted);">🕵️ Threat Hunting Retroattivo</div>
            <div style="font-size: 16px; font-weight: 700; margin-top: 4px; color: ${threatsCount > 0 ? '#f43f5e' : '#10b981'};">${Number(threatsCount)} Anomalie Storico</div>
            <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">Rianalisi query ultime 48 ore</div>
          </div>
          <div style="background: #07090e; border: 1px solid var(--card-border); border-radius: 10px; padding: 12px;">
            <div style="font-size: 11px; color: var(--text-muted);">🛡️ Resolver DNS & Leak Test</div>
            <div style="font-size: 16px; font-weight: 700; margin-top: 4px; color: ${dnsHealthy ? '#10b981' : '#f43f5e'};">${dnsHealthy ? 'Attivo & Integrale' : 'Degradato'}</div>
            <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">API ${escHtml(dnsLatency)} ms${escHtml(dnsRecBadge)}${escHtml(dnsSecBadge)}</div>
          </div>
        </div>

        <div style="background: rgba(255,255,255,0.02); border: 1px solid var(--card-border); border-radius: 10px; padding: 14px;">
          <div style="font-size: 12px; font-weight: 700; color: #f1f5f9; margin-bottom: 8px;">💡 Raccomandazioni Azionabili di Sicurezza:</div>
          <ul style="list-style: none; padding-left: 0;">
            ${recsHtml}
          </ul>
        </div>
      `;
    }

    async function approveDevice(ip) {
      if (!ip) return;
      try {
        const resp = await apiFetch('./api/devices/approve', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip: ip })
        });
        const data = await resp.json();
        if (resp.ok && data.status === 'success') {
          showToast(`✅ Dispositivo ${ip} approvato!`);
          updateDashboard();
        } else {
          alert('Errore approvazione: ' + (data.message || 'Errore sconosciuto'));
        }
      } catch (e) {
        alert('Errore di connessione: ' + e);
      }
    }

    async function quarantineDevice(ip) {
      if (!ip) return;
      if (!confirm(`Mettere ${ip} in quarantena DNS?\n\nAdGuard smetterà di risolvere qualsiasi nome per questo dispositivo. Non è un isolamento di rete: connessioni dirette a IP o DNS alternativi restano possibili (per un isolamento completo serve una VLAN o il firewall del router).`)) return;
      try {
        const resp = await apiFetch('./api/devices/block', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip: ip })
        });
        const data = await resp.json();
        if (resp.ok && data.status === 'success') {
          showToast(`⛔ Quarantena DNS attiva per ${ip}`);
          updateDashboard();
        } else {
          alert('Errore quarantena: ' + (data.message || 'Errore sconosciuto'));
        }
      } catch (e) {
        alert('Errore di connessione: ' + e);
      }
    }

    let currentOffenderTab = 'brand';
    let cachedOffendersData = null;

    async function fetchOffenders() {
      try {
        const resp = await apiFetch('./api/offenders');
        if (!resp.ok) return;
        cachedOffendersData = await resp.json();
        if (cachedOffendersData.summary) {
          const sumEl = document.getElementById('offendersSummaryText');
          if (sumEl) sumEl.innerText = cachedOffendersData.summary;
        }
        renderOffenders();
      } catch (e) {
        console.error("Offenders fetch error:", e);
      }
    }

    function switchOffenderTab(tabName) {
      currentOffenderTab = tabName;
      ['brand', 'device', 'category', 'geography'].forEach(t => {
        const btn = document.getElementById('tab' + t.charAt(0).toUpperCase() + t.slice(1));
        if (btn) {
          if (t === tabName) {
            btn.style.background = 'rgba(99, 102, 241, 0.35)';
            btn.style.borderColor = 'var(--indigo)';
            btn.style.color = '#fff';
          } else {
            btn.style.background = 'rgba(255, 255, 255, 0.05)';
            btn.style.borderColor = 'transparent';
            btn.style.color = '#94a3b8';
          }
        }
      });
      renderOffenders();
    }

    function renderOffenders() {
      if (!cachedOffendersData) return;
      const listEl = document.getElementById('offendersList');
      if (!listEl) return;

      let items = [];
      if (currentOffenderTab === 'brand') {
        items = cachedOffendersData.by_brand || [];
        listEl.innerHTML = items.length ? items.map(item => `
          <div class="device-item" style="flex-direction: column; align-items: stretch; gap: 8px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-size: 20px;">${escHtml(item.icon || '🏷️')}</span>
                <div>
                  <div style="font-weight: 700; font-size: 13px;">${escHtml(item.brand)}</div>
                  <div style="font-size: 11px; color: var(--text-muted);">${escHtml(item.flag || '')} ${escHtml(item.country || '')} • ${escHtml(item.category || '')}</div>
                </div>
              </div>
              <span style="font-weight: 800; font-size: 13px; color: var(--indigo);">${Number(item.percentage || 0)}%</span>
            </div>
            <div style="background: rgba(255,255,255,0.06); height: 5px; border-radius: 999px; overflow: hidden;">
              <div style="background: linear-gradient(90deg, #6366f1, #10b981); width: ${Number(item.percentage || 0)}%; height: 100%;"></div>
            </div>
            <div style="font-size: 10px; color: var(--text-muted); text-align: right;">${Number(item.count).toLocaleString()} tentativi bloccati</div>
          </div>
        `).join('') : '<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">Nessun brand rilevato nei blocchi finora.</div>';
      } else if (currentOffenderTab === 'device') {
        items = cachedOffendersData.by_device || [];
        listEl.innerHTML = items.length ? items.map(item => `
          <div class="device-item" style="flex-direction: column; align-items: stretch; gap: 8px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-size: 20px;">${escHtml(item.icon || '📱')}</span>
                <div>
                  <div style="font-weight: 700; font-size: 13px;">${escHtml(item.name || item.ip)}</div>
                  <div style="font-size: 11px; color: var(--text-muted); font-family: 'JetBrains Mono', monospace;">${escHtml(item.ip || '')}</div>
                </div>
              </div>
              <span style="font-weight: 800; font-size: 13px; color: var(--emerald);">${Number(item.percentage || 0)}%</span>
            </div>
            <div style="background: rgba(255,255,255,0.06); height: 5px; border-radius: 999px; overflow: hidden;">
              <div style="background: linear-gradient(90deg, #10b981, #f59e0b); width: ${Number(item.percentage || 0)}%; height: 100%;"></div>
            </div>
            <div style="font-size: 10px; color: var(--text-muted); text-align: right;">${Number(item.count).toLocaleString()} blocchi</div>
          </div>
        `).join('') : '<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">Nessuna attribuzione per dispositivo disponibile.</div>';
      } else if (currentOffenderTab === 'category') {
        items = cachedOffendersData.by_category || [];
        listEl.innerHTML = items.length ? items.map(item => `
          <div class="device-item" style="flex-direction: column; align-items: stretch; gap: 8px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-size: 20px;">${escHtml(item.icon || '🛡️')}</span>
                <div>
                  <div style="font-weight: 700; font-size: 13px;">${escHtml(item.name)}</div>
                  <div style="font-size: 11px; color: var(--text-muted);">${escHtml(item.category_id)}</div>
                </div>
              </div>
              <span style="font-weight: 800; font-size: 13px; color: var(--amber);">${Number(item.percentage || 0)}%</span>
            </div>
            <div style="background: rgba(255,255,255,0.06); height: 5px; border-radius: 999px; overflow: hidden;">
              <div style="background: linear-gradient(90deg, #f59e0b, #f43f5e); width: ${Number(item.percentage || 0)}%; height: 100%;"></div>
            </div>
            <div style="font-size: 10px; color: var(--text-muted); text-align: right;">${Number(item.count).toLocaleString()} minacce</div>
          </div>
        `).join('') : '<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">Nessuna categoria rilevata finora.</div>';
      } else if (currentOffenderTab === 'geography') {
        items = cachedOffendersData.by_geography || [];
        listEl.innerHTML = items.length ? items.map(item => `
          <div class="device-item" style="flex-direction: column; align-items: stretch; gap: 8px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-size: 24px;">${escHtml(item.flag || '🌍')}</span>
                <div>
                  <div style="font-weight: 700; font-size: 13px;">${escHtml(item.country_name)} (${escHtml(item.country_code)})</div>
                  <div style="font-size: 11px; color: var(--text-muted);">Destinazione esfiltrazione</div>
                </div>
              </div>
              <span style="font-weight: 800; font-size: 13px; color: #f43f5e;">${Number(item.percentage || 0)}%</span>
            </div>
            <div style="background: rgba(255,255,255,0.06); height: 5px; border-radius: 999px; overflow: hidden;">
              <div style="background: linear-gradient(90deg, #f43f5e, #6366f1); width: ${Number(item.percentage || 0)}%; height: 100%;"></div>
            </div>
            <div style="font-size: 10px; color: var(--text-muted); text-align: right;">${Number(item.count).toLocaleString()} connessioni bloccate</div>
          </div>
        `).join('') : '<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">Nessun dato geografico registrato finora.</div>';
      }
    }

    async function fetchSecurityAgents() {
      try {
        const resp = await apiFetch('./api/security/agents');
        if (!resp.ok) return;
        const data = await resp.json();
        const audit = data.audit_agent || {};
        const latest = audit.latest_audit || {};
        const access = data.access_monitor || {};
        const sum24 = access.summary_24h || {};

        const score = latest.health_score != null ? latest.health_score : '--';
        document.getElementById('agentsScoreBadge').innerText = `Audit ${score}/100`;
        document.getElementById('agentsAccessBadge').innerText = `Allarmi Accessi 24h: ${Number(sum24.total || 0)}`;

        const hostMetrics = audit.host_metrics || {};
        const l2Info = audit.l2_arp || {};
        const parts = [];
        if (latest.timestamp) parts.push(`Ultimo audit: ${latest.timestamp}`);
        if (hostMetrics.load_1m != null) parts.push(`Load: ${hostMetrics.load_1m}`);
        if (hostMetrics.mem_used_pct != null) parts.push(`RAM host: ${hostMetrics.mem_used_pct}%`);
        if (l2Info.arp_devices != null) parts.push(`ARP L2: ${l2Info.arp_devices} nodi`);
        const gem = data.gemini_usage || {};
        if (gem.calls_today != null) parts.push(`Gemini: ${gem.calls_today}/${gem.max_calls_per_day} chiamate (~${Number(gem.tokens_today || 0).toLocaleString()} tok)`);
        if (parts.length) {
          document.getElementById('agentsSummaryText').innerText = parts.join(' • ');
        }

        const sources = access.sources || {};
        const srcRow = document.getElementById('agentsSourcesRow');
        srcRow.innerHTML = Object.entries(sources).map(([name, info]) => {
          const ok = info && info.readable;
          const color = ok ? '#10b981' : '#f59e0b';
          const bg = ok ? 'rgba(16, 185, 129, 0.12)' : 'rgba(245, 158, 11, 0.12)';
          return `<span style="font-size: 11px; padding: 3px 9px; border-radius: 999px; border: 1px solid ${color}55; background: ${bg}; color: ${color}; font-family: 'JetBrains Mono', monospace;">${ok ? '●' : '○'} ${escHtml(name)}</span>`;
        }).join('');

        const events = access.recent_events || [];
        const evEl = document.getElementById('accessEventsList');
        if (!events.length) {
          evEl.innerHTML = `<div style="font-size: 12px; color: #10b981; padding: 8px 12px; background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.2); border-radius: 8px;">✅ Nessuna intrusione o tentativo sospetto nei log di accesso.</div>`;
        } else {
          evEl.innerHTML = events.slice(0, 8).map(ev => {
            const sev = ev.severity || 'WARNING';
            const sevColor = sev === 'CRITICAL' ? '#f43f5e' : (sev === 'WARNING' ? '#f59e0b' : '#3b82f6');
            return `
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 8px 12px; background: rgba(255,255,255,0.02); border: 1px solid var(--card-border); border-left: 3px solid ${sevColor}; border-radius: 8px;">
                <div style="min-width: 0;">
                  <div style="font-size: 12px; font-weight: 700; color: #f1f5f9;">${escHtml(ev.event_type)} • <span style="font-family: 'JetBrains Mono', monospace; color: ${sevColor};">${escHtml(ev.source_ip)}</span></div>
                  <div style="font-size: 11px; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">${escHtml(ev.summary)}</div>
                </div>
                <div style="font-size: 11px; color: var(--text-muted); text-align: right; flex-shrink: 0;">
                  <div>${escHtml(ev.source_log)}</div>
                  <div>${escHtml(ev.created_at || '')}</div>
                </div>
              </div>
            `;
          }).join('');
        }
      } catch (e) {
        // Non-fatal dashboard poll
      }
    }

    // Initial load and periodic polling every 4 seconds
    updateDashboard();
    fetchOffenders();
    fetchSecurityAgents();
    setInterval(() => { updateDashboard(); fetchOffenders(); fetchSecurityAgents(); }, 8000);
    fetchReport();
    setInterval(fetchReport, 60000);
    document.getElementById('btnSendReport').addEventListener('click', async () => {
      const btn = document.getElementById('btnSendReport');
      btn.disabled = true;
      try {
        const resp = await apiFetch('./api/report/send', { method: 'POST' });
        btn.innerText = resp.ok ? '✅ Inviato' : '⚠️ Invio fallito';
      } catch (e) {
        btn.innerText = '⚠️ Invio fallito';
      }
      setTimeout(() => { btn.innerText = '📨 Invia report'; btn.disabled = false; }, 4000);
    });

    async function fetchReport() {
      try {
        const resp = await apiFetch('./api/report?days=7');
        if (!resp.ok) return;
        const rep = await resp.json();
        const t = rep.totals || {};
        document.getElementById('reportSummary').innerText =
          `${Number(t.queries || 0).toLocaleString()} query • ${Number(t.blocked || 0).toLocaleString()} bloccate (${t.blocked_pct || 0}%) • ` +
          `${t.alerts_notified || 0} avvisi inviati • ${(rep.new_destinations || []).length} nuove destinazioni`;
        const devs = (rep.devices || []).slice().sort((a, b) => b.blocked - a.blocked).slice(0, 12);
        document.getElementById('reportDevices').innerHTML = devs.length ? devs.map(d => {
          const top = (d.top_blocked || []).map(b => `${escHtml(b.apex)} (${Number(b.count)})`).join(', ') || '—';
          return `
            <div class="device-item" style="flex-direction: column; align-items: flex-start; gap: 4px;">
              <div class="device-name">${escHtml(d.icon || '🔌')} ${escHtml(d.name)}</div>
              <div class="device-ip">${Number(d.blocked).toLocaleString()} / ${Number(d.queries).toLocaleString()} bloccate (${Number(d.blocked_pct)}%)</div>
              <div class="device-ip" style="opacity: 0.75;">${top}</div>
            </div>`;
        }).join('') : '<span style="font-size:12px; color: var(--text-muted);">Nessun dato ancora: i contatori si riempiono con il traffico.</span>';
        const findings = [];
        (rep.invisible_devices || []).forEach(h => findings.push(
          `👻 <strong>${escHtml(h.name)}</strong> (${escHtml(h.ip)}) è online ma non usa AdGuard: nessun blocco né avviso per questo dispositivo.`));
        (rep.ineffective_rules || []).forEach(r => findings.push(
          `🚨 Regola Sentinel non applicata da AdGuard: <code>${escHtml(r)}</code>`));
        (rep.new_destinations || []).slice(-5).forEach(ev => findings.push(
          `🆕 ${escHtml(ev.device)} → <code>${escHtml(ev.domain)}</code> (${escHtml(String(ev.when).slice(0, 10))})`));
        document.getElementById('reportFindings').innerHTML = findings.map(f => `<div style="margin-bottom: 4px;">${f}</div>`).join('');
      } catch (e) {
        document.getElementById('reportSummary').innerText = 'Report non disponibile.';
      }
    }
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    }
  </script>
</body>
</html>
"""

class SentinelDashboard:
    def __init__(self, settings: Settings, storage: StorageEngine, resolver: DeviceResolver, 
                 audit_engine: Optional[NetworkAuditEngine] = None,
                 offenders_engine: Optional[OffendersAnalyticsEngine] = None,
                 audit_worker: Optional[Any] = None,
                 access_agent: Optional[Any] = None,
                 gemini: Optional[Any] = None,
                 adguard_rules: Optional[AdGuardRuleManager] = None,
                 baseline: Optional[Any] = None,
                 health: Optional[HealthState] = None,
                 digest_worker: Optional[Any] = None):
        self.settings = settings
        self.baseline = baseline
        self.digest_worker = digest_worker
        self.health = health or default_health
        self.storage = storage
        self.resolver = resolver
        self.audit_engine = audit_engine or NetworkAuditEngine(settings, storage, resolver)
        self.offenders_engine = offenders_engine or OffendersAnalyticsEngine()
        self.audit_worker = audit_worker
        self.access_agent = access_agent
        self.gemini = gemini
        self.app = web.Application(
            client_max_size=12 * 1024 * 1024,
            middlewares=[self._auth_and_csrf_middleware],
        )
        # Shared with the Dispatcher when provided, so all AdGuard RMW cycles are serialized together
        self.adguard_rules = adguard_rules or AdGuardRuleManager(settings)
        self._stats_cache: Optional[Dict[str, Any]] = None
        self._stats_cache_at = 0.0
        self._stats_lock = asyncio.Lock()
        self.runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self._setup_routes()

    @web.middleware
    async def _auth_and_csrf_middleware(self, request: web.Request, handler):
        # 0. DNS-rebinding guard: only local hostnames / IP literals may address the console
        dash_cfg = getattr(self.settings, "dashboard", None)
        extra_hosts = list(getattr(dash_cfg, "allowed_hosts", []) or [])
        if not is_allowed_dashboard_host(request.host, extra_hosts):
            return web.json_response(
                {"status": "error", "message": "Host header not allowed (add it to dashboard.allowed_hosts)."},
                status=421,
            )

        # 1. Cross-origin CSRF guard on state-mutating requests
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = request.headers.get("Origin")
            if origin:
                origin_host = urlparse(origin).netloc.lower()
                req_host = (request.host or "").lower()
                if origin_host and req_host and origin_host != req_host:
                    return web.json_response({"status": "error", "message": "Cross-origin request rejected (CSRF)."}, status=403)

        # 2. Optional fail-closed API Key auth (bypassed only for real HA Supervisor Ingress proxy)
        expected_key = (getattr(getattr(self.settings, "dashboard", None), "api_key", "") or "").strip()
        if expected_key and request.path.startswith("/api/"):
            remote_ip = (request.remote or "").strip()
            is_ha_ingress = bool(request.headers.get("X-Ingress-Path")) and (
                remote_ip.startswith("172.30.32.") or remote_ip in ("127.0.0.1", "::1")
            )
            if not is_ha_ingress:
                provided_key = request.headers.get("X-API-Key", "")
                if not provided_key:
                    auth_hdr = request.headers.get("Authorization", "")
                    if auth_hdr.lower().startswith("bearer "):
                        provided_key = auth_hdr[7:].strip()
                if not provided_key:
                    provided_key = request.query.get("api_key", "")
                if not provided_key or not hmac.compare_digest(provided_key, expected_key):
                    return web.json_response({"status": "error", "message": "Unauthorized: invalid or missing API key."}, status=401)

        return await handler(request)

    async def _inject_adguard_user_rule(self, rule_str: str) -> bool:
        """Serialized Read-Modify-Write helper preventing concurrent AdGuard rule overwrites."""
        return await self.adguard_rules.inject(rule_str)

    async def _remove_adguard_user_rule(self, rule_str: str) -> bool:
        return await self.adguard_rules.remove(rule_str)

    @staticmethod
    def _protected_ips() -> set:
        """Never quarantine/sterilize loopback: it would cut off the host's own DNS."""
        return {"127.0.0.1", "::1", "0.0.0.0", "::"}

    def _setup_routes(self):
        self.app.router.add_get("/", self.handle_index)
        self.app.router.add_get("/manifest.json", self.handle_manifest)
        self.app.router.add_get("/sw.js", self.handle_sw)
        self.app.router.add_get("/favicon.ico", self.handle_favicon)
        self.app.router.add_get("/api/stats", self.handle_api_stats)
        self.app.router.add_get("/api/shields", self.handle_api_shields)
        self.app.router.add_post("/api/shields/toggle", self.handle_api_shields_toggle)
        self.app.router.add_get("/api/blocked_queries", self.handle_api_blocked_queries)
        self.app.router.add_post("/api/unbreak", self.handle_api_unbreak)
        self.app.router.add_post("/api/report_unbreak", self.handle_api_report_unbreak)
        self.app.router.add_post("/api/scan", self.handle_api_scan)
        self.app.router.add_get("/api/scan/latest", self.handle_api_scan_latest)
        self.app.router.add_get("/healthz", self.handle_healthz)
        self.app.router.add_get("/api/report", self.handle_api_report)
        self.app.router.add_post("/api/report/send", self.handle_api_report_send)
        self.app.router.add_get("/api/devices", self.handle_api_devices)
        self.app.router.add_post("/api/devices/approve", self.handle_api_approve_device)
        self.app.router.add_post("/api/devices/block", self.handle_api_block_device)
        self.app.router.add_get("/api/offenders", self.handle_api_offenders)
        self.app.router.add_post("/api/sterile-room/activate", self.handle_api_activate_sterile_room)
        self.app.router.add_post("/api/sterile-room/deactivate", self.handle_api_deactivate_sterile_room)
        self.app.router.add_get("/api/sterile-room/status", self.handle_api_sterile_room_status)
        self.app.router.add_get("/api/security/agents", self.handle_api_security_agents)
        self.app.router.add_get("/api/access_events", self.handle_api_access_events)

    async def handle_index(self, request: web.Request) -> web.Response:
        return web.Response(text=HTML_TEMPLATE, content_type="text/html")

    async def handle_manifest(self, request: web.Request) -> web.Response:
        return web.json_response({
            "name": "Sentinel Core Console",
            "short_name": "Sentinel",
            "start_url": "./",
            "display": "standalone",
            "background_color": "#090d14",
            "theme_color": "#090d14",
            "description": "Local DNS Defense, 15 IoT Privacy Shields & Threat Monitor",
            "icons": [
                {
                    "src": "./favicon.ico",
                    "sizes": "48x48 192x192",
                    "type": "image/png"
                }
            ]
        })

    async def handle_sw(self, request: web.Request) -> web.Response:
        return web.Response(
            text="self.addEventListener('fetch', () => {});",
            content_type="application/javascript",
        )

    async def handle_favicon(self, request: web.Request) -> web.Response:
        icon_path = Path(__file__).resolve().parent.parent / "extension" / "icons" / "icon48.png"
        if icon_path.exists():
            return web.Response(body=icon_path.read_bytes(), content_type="image/png")
        return web.Response(status=204)

    async def handle_api_shields(self, request: web.Request) -> web.Response:
        """Returns all 15 defense shields with current states and metadata."""
        shields = get_all_shields()
        return web.json_response({"status": "success", "shields": shields})

    async def handle_api_shields_toggle(self, request: web.Request) -> web.Response:
        """Toggles or snoozes a defense shield: 'ACTIVE', 'PAUSED_1H', or 'DISABLED'."""
        try:
            body = await request.json()
            shield_id = body.get("id") or body.get("shield_id")
            status = body.get("status", "ACTIVE")
            if not shield_id:
                return web.json_response({"status": "error", "message": "ID scudo mancante."}, status=400)
            res = set_shield_status(shield_id, status)
            if hasattr(self.storage, "set_checkpoint"):
                try:
                    self.storage.set_checkpoint("shield_states_json", json.dumps(export_shield_states()))
                except Exception as save_err:
                    logger.warning(f"Could not persist shield states: {save_err}")
            return web.json_response({"status": "success", "shield": res})
        except Exception as e:
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def _fetch_adguard_stats(self) -> Dict[str, Any]:
        """Fetches AdGuard stats, cached briefly: the UI polls 3 endpoints every 8s that all need them."""
        async with self._stats_lock:
            now = time.monotonic()
            if self._stats_cache is not None and (now - self._stats_cache_at) < _STATS_CACHE_TTL_SEC:
                return self._stats_cache
            stats = await self._fetch_adguard_stats_uncached()
            self._stats_cache, self._stats_cache_at = stats, now
            return stats

    async def _fetch_adguard_stats_uncached(self) -> Dict[str, Any]:
        """Fetches live telemetry statistics from AdGuard Home REST API."""
        base_url = self.settings.adguard.base_url
        creds = f"{self.settings.adguard.username}:{self.settings.adguard.password}".encode("utf-8")
        headers = {"Authorization": f"Basic {base64.b64encode(creds).decode('ascii')}"}

        stats = {
            "num_dns_queries": 0,
            "num_blocked_filtering": 0,
            "top_blocked_domains": [],
            "reachable": False,
        }

        try:
            timeout = aiohttp.ClientTimeout(total=3.0)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(f"{base_url}/control/stats", headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        stats["reachable"] = True
                        stats["num_dns_queries"] = data.get("num_dns_queries", 0)
                        stats["num_blocked_filtering"] = data.get("num_blocked_filtering", 0)
                        avg = data.get("avg_processing_time")
                        if isinstance(avg, (int, float)):
                            stats["avg_processing_ms"] = round(float(avg) * 1000.0, 2)
                        
                        top_raw = data.get("top_blocked_domains", [])
                        parsed_top = []
                        for item in top_raw[:12]:
                            for domain, count in item.items():
                                parsed_top.append({"domain": domain, "count": count})
                        stats["top_blocked_domains"] = parsed_top
        except Exception as e:
            logger.warning(f"Dashboard failed to query AdGuard stats: {e}")

        return stats

    async def handle_api_stats(self, request: web.Request) -> web.Response:
        stats = await self._fetch_adguard_stats()
        
        dns_queries = stats["num_dns_queries"]
        blocked_queries = stats["num_blocked_filtering"]
        percentage = round((blocked_queries / dns_queries * 100), 1) if dns_queries > 0 else 0.0

        baseline_overview: Dict[str, Any] = {}
        if self.baseline is not None:
            try:
                overview = self.baseline.overview()
                baseline_overview = overview if isinstance(overview, dict) else {}
            except Exception as exc:
                logger.debug(f"Baseline overview unavailable: {exc}")

        devices_list: List[Dict[str, Any]] = []
        if hasattr(self.storage, "get_devices"):
            try:
                res = self.storage.get_devices()
                if isinstance(res, list) and len(res) > 0:
                    devices_list = [
                        {
                            "name": d.get("hostname") or d.get("name") or d.get("ip"),
                            "ip": d.get("ip"),
                            "icon": d.get("icon") or "🔌",
                            "approval_status": d.get("approval_status", "APPROVED"),
                            "category": d.get("category", "DEVICE"),
                            "baseline": baseline_overview.get(device_key_for(d.get("ip") or "", d)),
                        }
                        for d in res if isinstance(d, dict)
                    ]
            except Exception:
                devices_list = []

        all_shields = get_all_shields()
        active_count = len([s for s in all_shields if s.get("status") != "DISABLED"])

        alerts_7d = {"notified": 0, "dismissed": 0}
        if hasattr(self.storage, "count_candidates_by_status"):
            try:
                counts = self.storage.count_candidates_by_status(7)
                if isinstance(counts, dict):
                    alerts_7d = {"notified": int(counts.get("NOTIFIED", 0)), "dismissed": int(counts.get("DISMISSED", 0))}
            except Exception:
                pass

        system_status = self._system_status(stats)

        payload = {
            "dns_queries": dns_queries,
            "blocked_queries": blocked_queries,
            "blocked_percentage": percentage,
            "avg_processing_ms": stats.get("avg_processing_ms"),
            "baseline": {
                "total": len(devices_list),
                "stable": sum(1 for d in devices_list if (d.get("baseline") or {}).get("status") == "STABLE"),
                "learning": sum(1 for d in devices_list if (d.get("baseline") or {}).get("status") == "LEARNING"),
                "dynamic": sum(1 for d in devices_list if (d.get("baseline") or {}).get("status") == "DYNAMIC"),
            },
            "alerts_7d": alerts_7d,
            "shields_total": len(all_shields),
            "shields_active": active_count,
            "shields": all_shields,
            "top_blocked": stats["top_blocked_domains"],
            "devices": devices_list,
            "system_status": system_status,
        }
        return web.json_response(payload)

    def _system_status(self, stats: Dict[str, Any]) -> str:
        """Honest one-line status: degraded loops or an unreachable AdGuard are never shown as 'protected'."""
        snap = self.health.snapshot()
        failing = [name for name, comp in snap["components"].items() if not comp["ok"]]
        if failing:
            return "DEGRADATO: " + ", ".join(failing)
        if not stats.get("reachable", True):
            return "ADGUARD NON RAGGIUNGIBILE"
        return "PROTEZIONE ATTIVA"

    async def handle_api_report(self, request: web.Request) -> web.Response:
        """Per-device privacy report (default: last 7 days)."""
        try:
            days = max(1, min(90, int(request.query.get("days", "7"))))
        except ValueError:
            days = 7
        report = await asyncio.to_thread(build_report, self.storage, self.baseline, days)
        return web.json_response(report)

    async def handle_api_report_send(self, request: web.Request) -> web.Response:
        """Pushes the weekly digest to Home Assistant now (e.g. to preview it)."""
        if self.digest_worker is None:
            return web.json_response({"status": "error", "message": "Digest non configurato."}, status=503)
        sent = await self.digest_worker.send()
        return web.json_response({"status": "success" if sent else "error"}, status=200 if sent else 502)

    async def handle_healthz(self, request: web.Request) -> web.Response:
        """Liveness probe for Uptime Kuma: 200 when every critical loop reports in time, else 503."""
        snap = self.health.snapshot()
        return web.json_response(snap, status=200 if snap["status"] == "ok" else 503)

    async def handle_api_blocked_queries(self, request: web.Request) -> web.Response:
        """Returns recent blocked domains for user unbreak inspection."""
        stats = await self._fetch_adguard_stats()
        top_blocked = stats.get("top_blocked_domains", [])
        
        results = []
        for item in top_blocked:
            dom = item.get("domain", "")
            results.append({
                "domain": dom,
                "count": item.get("count", 0),
                "is_unbroken": is_essential_companion_domain(dom),
                "category": "Tracker / Telemetria"
            })
        return web.json_response({"blocked_domains": results})

    async def handle_api_unbreak(self, request: web.Request) -> web.Response:
        """1-Click Unbreak: instantly adds @@||domain^ to AdGuard Home user rules and in-memory allowlist."""
        try:
            body = await request.json()
            domain = body.get("domain", "").strip().lower()
            if not domain or not re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", domain) or not is_valid_hostname(domain):
                return web.json_response({"status": "error", "message": "Formato dominio non valido."}, status=400)
            if not _PSL(domain).domain:
                return web.json_response(
                    {"status": "error", "message": "Impossibile sbloccare un intero suffisso pubblico (es. co.uk)."},
                    status=400,
                )

            # 1. Update in-memory allowlist immediately
            add_runtime_allowlist_domain(domain)

            # 2. Update AdGuard Home user_rules via serialized RMW helper
            allow_rule = f"@@||{domain}^"
            adguard_updated = await self._inject_adguard_user_rule(allow_rule)

            return web.json_response({
                "status": "success",
                "domain": domain,
                "rule": allow_rule,
                "adguard_synced": adguard_updated,
                "message": f"Dominio '{domain}' sbloccato con successo! Regola '{allow_rule}' applicata."
            })
        except Exception as e:
            logger.error(f"Unbreak exception: {e}")
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def handle_api_report_unbreak(self, request: web.Request) -> web.Response:
        """Prepares a zero-knowledge sanitized GitHub issue report link for community unbreak sharing."""
        try:
            body = await request.json()
            domain = body.get("domain", "").strip().lower()
            device_name = body.get("device_name", "Dispositivo IoT").strip()
            device_category = body.get("device_category", "Altro").strip()
            notes = body.get("notes", "Sbloccato per ripristinare il corretto funzionamento dell'applicazione companion.").strip()

            if not domain or not re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", domain):
                return web.json_response({"status": "error", "message": "Formato dominio non valido."}, status=400)

            issue_title = f"[Device Compatibility] Unbreak rule for {device_name} ({domain})"
            issue_body = (
                f"### 📱 Dispositivo / Applicazione\n"
                f"- **Modello / Categoria**: {device_name} ({device_category})\n\n"
                f"### 🌐 Dominio di Controllo Sbloccato\n"
                f"`{domain}`\n\n"
                f"### 🛠️ Regola AdGuard Home Applicata\n"
                f"`@@||{domain}^`\n\n"
                f"### 📝 Dettagli del Problema Risolto\n"
                f"{notes}\n\n"
                f"---\n"
                f"🔒 *Segnalazione Zero-Knowledge generata dalla console Sentinel Core: nessun indirizzo IP, identificativo MAC, timestamp o informazione personale è inclusa.*"
            )

            encoded_title = urllib.parse.quote(issue_title)
            encoded_body = urllib.parse.quote(issue_body)
            github_issue_url = (
                f"https://github.com/umbette/sentinel/issues/new"
                f"?title={encoded_title}&body={encoded_body}&labels=device-compatibility,zero-knowledge-unbreak"
            )

            return web.json_response({
                "status": "success",
                "domain": domain,
                "device_name": device_name,
                "issue_title": issue_title,
                "issue_body": issue_body,
                "github_issue_url": github_issue_url
            })
        except Exception as e:
            logger.error(f"Report unbreak exception: {e}")
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def handle_api_scan(self, request: web.Request) -> web.Response:
        """Executes on-demand network hygiene, exposure probe, and threat backtracking audit."""
        try:
            timeout = aiohttp.ClientTimeout(total=4.0)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                report = await self.audit_engine.run_audit(session=session, check_ports=True)
            return web.json_response(report)
        except Exception as e:
            logger.error(f"Error running network audit scan: {e}")
            report = await self.audit_engine.run_audit(session=None, check_ports=False)
            return web.json_response(report)

    async def handle_api_scan_latest(self, request: web.Request) -> web.Response:
        """Returns the most recent security audit report."""
        latest = self.storage.get_latest_audit() if hasattr(self.storage, "get_latest_audit") else None
        if not latest:
            report = await self.audit_engine.run_audit(session=None, check_ports=False)
            return web.json_response(report)
        return web.json_response(latest.get("report", latest))

    async def handle_api_devices(self, request: web.Request) -> web.Response:
        """Returns registered network devices and admission control status."""
        devices = self.storage.get_devices() if hasattr(self.storage, "get_devices") else []
        return web.json_response({"devices": devices})

    async def handle_api_approve_device(self, request: web.Request) -> web.Response:
        """Approves a device from admission control quarantine."""
        try:
            body = await request.json()
            ip = (body.get("ip") or "").strip()
            if not ip:
                return web.json_response({"status": "error", "message": "IP mancante."}, status=400)
            if not is_valid_client_ip(ip):
                return web.json_response({"status": "error", "message": "IP non valido."}, status=400)
            if hasattr(self.storage, "set_device_status"):
                self.storage.set_device_status(ip, "APPROVED", notes="Approved via Dashboard")
            # Lift any previous quarantine rule, otherwise the device stays blackholed in AdGuard
            adguard_synced = await self._remove_adguard_user_rule(quarantine_rule(ip))
            return web.json_response({"status": "success", "ip": ip, "approval_status": "APPROVED", "adguard_synced": adguard_synced})
        except Exception as e:
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def handle_api_block_device(self, request: web.Request) -> web.Response:
        """Quarantines / blocks a device from the network."""
        try:
            body = await request.json()
            ip = (body.get("ip") or "").strip()
            if not ip:
                return web.json_response({"status": "error", "message": "IP mancante."}, status=400)
            if not is_valid_client_ip(ip) or ip in self._protected_ips():
                return web.json_response({"status": "error", "message": "IP non valido o protetto."}, status=400)
            if hasattr(self.storage, "set_device_status"):
                self.storage.set_device_status(ip, "BLOCKED", notes="Quarantined via Dashboard")

            # Inject AdGuard blocking rule atomically
            adguard_synced = await self._inject_adguard_user_rule(quarantine_rule(ip))

            return web.json_response({"status": "success", "ip": ip, "approval_status": "BLOCKED", "adguard_synced": adguard_synced})
        except Exception as e:
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def handle_api_offenders(self, request: web.Request) -> web.Response:
        """Returns 4-vector analytics breakdown of offenders by Brand, Device, Category, and Geography."""
        try:
            stats = await self._fetch_adguard_stats()
            top_blocked = stats.get("top_blocked_domains", [])
            devices = self.storage.get_devices() if hasattr(self.storage, "get_devices") else []
            overview = self.offenders_engine.compute_offenders_overview(top_blocked, devices)
            return web.json_response(overview)
        except Exception as e:
            logger.error(f"Error computing offenders overview: {e}")
            overview = self.offenders_engine.compute_offenders_overview([])
            return web.json_response(overview)

    async def handle_api_activate_sterile_room(self, request: web.Request) -> web.Response:
        """Activates Stanza Sterile (Sterile Chamber) on a client IP."""
        try:
            body = await request.json()
            ip = (body.get("ip") or "").strip()
            try:
                duration = int(body.get("duration", 30))
            except (TypeError, ValueError):
                return web.json_response({"status": "error", "message": "Durata non valida."}, status=400)
            duration = max(1, min(duration, 24 * 60))  # 1 minute .. 24 hours
            reason = str(body.get("reason", "Hardware Wallet Setup"))[:120]
            if not ip:
                return web.json_response({"status": "error", "message": "IP mancante."}, status=400)
            if not is_valid_client_ip(ip) or ip in self._protected_ips():
                return web.json_response({"status": "error", "message": "IP non valido o protetto."}, status=400)
            res = activate_sterile_chamber(ip, duration_minutes=duration, reason=reason)
            return web.json_response({"status": "success", "session": res})
        except Exception as e:
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def handle_api_deactivate_sterile_room(self, request: web.Request) -> web.Response:
        """Deactivates Stanza Sterile (Sterile Chamber) on a client IP."""
        try:
            body = await request.json()
            ip = (body.get("ip") or "").strip()
            if not ip:
                return web.json_response({"status": "error", "message": "IP mancante."}, status=400)
            success = deactivate_sterile_chamber(ip)
            # Lift the per-domain blackhole rules injected while the chamber was active
            for rule in sterile_chamber_manager.pop_injected_rules(ip):
                await self._remove_adguard_user_rule(rule)
            return web.json_response({"status": "success" if success else "not_found", "client_ip": ip, "is_active": False})
        except Exception as e:
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def handle_api_sterile_room_status(self, request: web.Request) -> web.Response:
        """Returns active Stanza Sterile chamber sessions."""
        try:
            ip = request.query.get("ip")
            status = get_sterile_chamber_status(ip)
            return web.json_response({"status": "success", **status})
        except Exception as e:
            return web.json_response({"status": "error", "message": str(e)}, status=500)

    async def handle_api_security_agents(self, request: web.Request) -> web.Response:
        """Returns status and telemetry for the scheduled security audit and access log agents."""
        latest_audit = self.storage.get_latest_audit() if hasattr(self.storage, "get_latest_audit") else None
        audit_summary = None
        if latest_audit:
            audit_summary = {
                "timestamp": latest_audit.get("timestamp"),
                "health_score": latest_audit.get("health_score"),
                "devices_scanned": latest_audit.get("devices_scanned"),
                "open_ports_count": latest_audit.get("open_ports_count"),
                "threats_found": latest_audit.get("threats_found"),
                "dns_healthy": bool(latest_audit.get("dns_healthy")),
            }

        l2_host = (
            self.audit_engine.audit_l2_and_host_health()
            if hasattr(self.audit_engine, "audit_l2_and_host_health")
            else {}
        )
        audit_agent_info = {
            "enabled": bool(getattr(self.settings, "audit", None) and self.settings.audit.enabled),
            "interval_sec": getattr(self.settings.audit, "interval_sec", 21600),
            "runs_count": getattr(self.audit_worker, "runs_count", 0) if self.audit_worker else 0,
            "last_run_at": getattr(self.audit_worker, "last_run_at", None) if self.audit_worker else None,
            "latest_audit": audit_summary,
            "l2_arp": l2_host.get("l2_arp", {}),
            "host_metrics": l2_host.get("host_metrics", {}),
        }

        access_info = (
            self.access_agent.get_status()
            if self.access_agent and hasattr(self.access_agent, "get_status")
            else {
                "enabled": bool(getattr(self.settings, "access_monitor", None) and self.settings.access_monitor.enabled),
                "poll_interval_sec": getattr(self.settings.access_monitor, "poll_interval_sec", 30),
                "scans_count": 0,
                "last_scan_at": None,
                "events_detected": 0,
                "sources": {},
            }
        )
        summary_24h = (
            self.storage.get_access_event_summary(hours=24)
            if hasattr(self.storage, "get_access_event_summary")
            else {"window_hours": 24, "total": 0, "by_type": {}, "by_severity": {}}
        )
        recent_events = (
            self.storage.get_recent_access_events(limit=15)
            if hasattr(self.storage, "get_recent_access_events")
            else []
        )

        gemini_usage = (
            self.gemini.get_usage_stats()
            if self.gemini and hasattr(self.gemini, "get_usage_stats")
            else {
                "model": getattr(self.settings.gemini, "model", ""),
                "calls_today": 0,
                "max_calls_per_day": getattr(self.settings.gemini, "max_calls_per_day", 150),
                "max_calls_per_minute": getattr(self.settings.gemini, "max_calls_per_minute", 10),
                "tokens_today": 0,
                "budget_blocked_calls": 0,
                "circuit_open": False,
            }
        )

        return web.json_response({
            "audit_agent": audit_agent_info,
            "gemini_usage": gemini_usage,
            "access_monitor": {
                **access_info,
                "summary_24h": summary_24h,
                "recent_events": recent_events,
            },
        })

    async def handle_api_access_events(self, request: web.Request) -> web.Response:
        """Returns recent access/intrusion events detected from host and service logs."""
        try:
            limit = min(100, max(1, int(request.query.get("limit", "25"))))
        except ValueError:
            limit = 25
        events = self.storage.get_recent_access_events(limit=limit) if hasattr(self.storage, "get_recent_access_events") else []
        summary = self.storage.get_access_event_summary(hours=24) if hasattr(self.storage, "get_access_event_summary") else {}
        return web.json_response({"events": events, "summary_24h": summary})

    async def start(self):
        host = self.settings.dashboard.host
        port = self.settings.dashboard.port
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self._site = web.TCPSite(self.runner, host, port)
        await self._site.start()
        logger.info(f"🚀 Sentinel Core Dashboard live at http://{host}:{port}")

    async def stop(self):
        if self.runner:
            await self.runner.cleanup()
            logger.info("Sentinel Dashboard stopped.")
