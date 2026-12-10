"""
Installation doctor: ``python -m src.doctor`` (or ``docker exec ai-hunter python -m src.doctor``).

Checks, in plain language, everything Sentinel needs to actually protect the network and says
how to fix what is missing. Exit code 1 when a blocking problem is found.
"""

import asyncio
import base64
import os
import sys
from dataclasses import dataclass
from typing import List, Optional

import aiohttp

from src.adguard_rules import AdGuardRuleManager
from src.config import Settings

OK, WARN, FAIL = "ok", "warn", "fail"
_ICON = {OK: "✅", WARN: "⚠️ ", FAIL: "❌"}


@dataclass
class Check:
    level: str
    message: str


async def _get_json(session: aiohttp.ClientSession, url: str, headers: dict):
    async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=8.0)) as resp:
        data = None
        if resp.status == 200:
            try:
                data = await resp.json(content_type=None)
            except Exception:
                data = None
        return resp.status, data


async def check_adguard(settings: Settings, session: aiohttp.ClientSession) -> List[Check]:
    out: List[Check] = []
    base = settings.adguard.base_url
    creds = f"{settings.adguard.username}:{settings.adguard.password}".encode("utf-8")
    headers = {"Authorization": f"Basic {base64.b64encode(creds).decode('ascii')}"}
    try:
        status, data = await _get_json(session, f"{base}/control/status", headers)
    except Exception as exc:
        return [Check(FAIL, f"AdGuard Home non raggiungibile su {base} ({type(exc).__name__}). Controlla adguard.host/port.")]
    if status in (401, 403):
        return [Check(FAIL, "AdGuard rifiuta le credenziali: controlla ADGUARD_USERNAME / ADGUARD_PASSWORD nel file .env.")]
    if status != 200 or not isinstance(data, dict):
        return [Check(FAIL, f"AdGuard ha risposto HTTP {status} a /control/status.")]
    out.append(Check(OK, f"AdGuard Home raggiungibile (versione {data.get('version', '?')})."))
    if not data.get("protection_enabled", True):
        out.append(Check(FAIL, "La protezione di AdGuard è disattivata: nessun blocco viene applicato."))

    status, qcfg = await _get_json(session, f"{base}/control/querylog/config", headers)
    if status != 200:
        status, qcfg = await _get_json(session, f"{base}/control/querylog_info", headers)
    if status == 200 and isinstance(qcfg, dict):
        if not qcfg.get("enabled", True):
            out.append(Check(FAIL, "Il querylog di AdGuard è disattivato: Sentinel non vede alcuna query."))
        else:
            days = None
            interval = qcfg.get("interval")
            if isinstance(interval, (int, float)) and interval > 0:
                # New API: milliseconds; legacy querylog_info: days
                days = interval / 86_400_000 if interval > 1000 else interval
            if days is not None and days < 7:
                out.append(Check(WARN, f"Il querylog conserva solo {days:g} giorni: la baseline impara meglio con ≥ 7 (consigliati 30)."))
            else:
                out.append(Check(OK, "Querylog attivo" + (f" ({days:g} giorni di storico)." if days else ".")))
        if qcfg.get("anonymize_client_ip"):
            out.append(Check(FAIL, "AdGuard anonimizza gli IP dei client: Sentinel non può distinguere i dispositivi. Disattiva 'Anonimizza IP client'."))
    else:
        out.append(Check(WARN, "Impossibile leggere la configurazione del querylog."))

    status, filt = await _get_json(session, f"{base}/control/filtering/status", headers)
    if status == 200 and isinstance(filt, dict):
        if not filt.get("enabled", True):
            out.append(Check(FAIL, "Il filtering di AdGuard è disattivato."))
        lists = [f for f in (filt.get("filters") or []) if f.get("enabled")]
        out.append(Check(OK if lists else WARN, f"{len(lists)} liste di blocco attive in AdGuard."
                         + ("" if lists else " Aggiungi almeno una lista (es. HaGeZi Pro).")))
    return out


async def check_rules(settings: Settings, session: aiohttp.ClientSession) -> List[Check]:
    async def _factory():
        return session

    result = await AdGuardRuleManager(settings, session_factory=_factory).verify_all()
    if result.get("error"):
        return [Check(WARN, f"Verifica delle regole Sentinel non riuscita: {result['error']}")]
    if result["ineffective"]:
        return [Check(FAIL, f"{len(result['ineffective'])} regole Sentinel NON applicate da AdGuard "
                            f"(es. {result['ineffective'][0]}): probabile allowlist che le scavalca.")]
    return [Check(OK, f"Tutte le {result['checked']} regole Sentinel sono applicate da AdGuard.")]


async def check_home_assistant(settings: Settings, session: aiohttp.ClientSession) -> List[Check]:
    ha = settings.home_assistant
    if not ha.token:
        return [Check(WARN, "HASS_TOKEN non impostato: nessuna notifica (dashboard comunque attiva).")]
    headers = {"Authorization": f"Bearer {ha.token}"}
    try:
        status, _ = await _get_json(session, f"{ha.base_url}/api/", headers)
    except Exception as exc:
        return [Check(FAIL, f"Home Assistant non raggiungibile su {ha.base_url} ({type(exc).__name__}).")]
    if status == 401:
        return [Check(FAIL, "Home Assistant rifiuta il token: rigenera un token di lunga durata (HASS_TOKEN).")]
    if status != 200:
        return [Check(FAIL, f"Home Assistant ha risposto HTTP {status}.")]
    out = [Check(OK, "Home Assistant raggiungibile, token valido.")]
    status, services = await _get_json(session, f"{ha.base_url}/api/services", headers)
    if status == 200 and isinstance(services, list):
        notify = next((d for d in services if d.get("domain") == "notify"), {})
        if ha.notify_service not in (notify.get("services") or {}):
            out.append(Check(FAIL, f"Il servizio notify.{ha.notify_service} non esiste: le notifiche push falliranno "
                                   "(imposta HASS_NOTIFY_SERVICE, es. mobile_app_<telefono>)."))
        else:
            out.append(Check(OK, f"Servizio di notifica notify.{ha.notify_service} presente."))
    return out


def check_static(settings: Settings, config_path: str) -> List[Check]:
    out: List[Check] = []
    if not os.path.exists(config_path):
        out.append(Check(WARN, f"{config_path} non trovato: uso i valori predefiniti."))
    if not settings.gemini.api_key:
        out.append(Check(WARN, "GEMINI_API_KEY assente: le anomalie sono valutate con euristiche locali (meno precise, nessun costo)."))
    else:
        out.append(Check(OK, "Chiave Gemini presente."))
    dash = settings.dashboard
    if dash.enabled and dash.host not in ("127.0.0.1", "localhost", "::1") and not dash.api_key:
        out.append(Check(WARN, "La dashboard è in ascolto sulla LAN senza dashboard.api_key: chiunque in rete può approvare o bloccare."))
    if not settings.baseline.enabled:
        out.append(Check(WARN, "La baseline per dispositivo è disattivata: è il rilevatore più affidabile."))
    return out


async def run_checks(settings: Settings, config_path: str,
                     session: Optional[aiohttp.ClientSession] = None) -> List[Check]:
    checks = check_static(settings, config_path)
    owned = session is None
    session = session or aiohttp.ClientSession()
    try:
        adguard = await check_adguard(settings, session)
        checks += adguard
        if not any(c.level == FAIL for c in adguard):
            checks += await check_rules(settings, session)
        checks += await check_home_assistant(settings, session)
    finally:
        if owned:
            await session.close()
    return checks


def main() -> int:
    config_path = os.getenv("SENTINEL_CONFIG", "/app/config.yaml")
    settings = Settings.load(config_path)
    checks = asyncio.run(run_checks(settings, config_path))
    for c in checks:
        print(f"{_ICON[c.level]} {c.message}")
    failures = sum(1 for c in checks if c.level == FAIL)
    print(f"\n{'Nessun problema bloccante.' if not failures else f'{failures} problemi bloccanti.'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
