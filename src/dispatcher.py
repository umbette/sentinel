import asyncio
import json
import logging
import datetime
import os
from pathlib import Path
from typing import Optional, List
import aiohttp
import tldextract
from src.config import Settings
from src.storage import StorageEngine
from src.device_resolver import DeviceResolver
from src.adguard_rules import AdGuardRuleManager, is_valid_client_ip, is_valid_hostname, quarantine_rule

logger = logging.getLogger("sentinel.dispatcher")

tld_cache_env = os.environ.get("TLD_CACHE_DIR")
if tld_cache_env:
    _cache_dir = Path(tld_cache_env)
elif Path("/app").is_dir() and os.access("/app", os.W_OK):
    _cache_dir = Path("/app/data/.tld_cache")
else:
    _cache_dir = Path(__file__).resolve().parent.parent / "data" / ".tld_cache"
_cache_dir.mkdir(parents=True, exist_ok=True)
_extractor = tldextract.TLDExtract(cache_dir=str(_cache_dir))

def _is_public_suffix(domain: str) -> bool:
    """True when the name is itself a public suffix (e.g. 'com', 'co.uk'): never block/allow those wholesale."""
    ext = _extractor(domain)
    return not ext.domain

def get_apex_domain(domain: str) -> str:
    """
    Extracts the registered apex domain using the Public Suffix List.
    Prevents whitelisting multi-part ccTLDs (e.g. *.co.uk, *.gov.it).
    """
    ext = _extractor(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return domain.lower()

class Dispatcher:
    def __init__(self, settings: Settings, storage: StorageEngine, device_resolver: Optional[DeviceResolver] = None):
        self.settings = settings
        self.storage = storage
        self.device_resolver = device_resolver or DeviceResolver(settings)
        self._running = False
        self._session: Optional[aiohttp.ClientSession] = None
        # Single shared RMW manager: the dashboard reuses it so concurrent edits never clobber each other
        self.adguard_rules = AdGuardRuleManager(settings, session_factory=lambda: self.get_session())

    async def get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self):
        self._running = False
        if self._session and not self._session.closed:
            await self._session.close()

    # -------------------------------------------------------------
    # 1. Transactional Read-Modify-Write Rule Injection (AdGuard)
    # -------------------------------------------------------------
    async def inject_adguard_rule(self, rule_str: str) -> bool:
        """
        Safely appends a rule to AdGuard Home user_rules using a serialized Read-Modify-Write.
        Never overwrites or deletes pre-existing user rules. The rule is tagged by a preceding
        '! sentinel' comment line (inline comments would make AdGuard ignore the rule).
        """
        return await self.adguard_rules.inject(rule_str)

    async def remove_adguard_rule(self, rule_str: str) -> bool:
        """Removes a Sentinel rule (and its marker comment) from AdGuard Home user_rules."""
        return await self.adguard_rules.remove(rule_str)

    # -------------------------------------------------------------
    # 2. Home Assistant Mobile & Persistent Notification Dispatch
    # -------------------------------------------------------------
    async def send_mobile_alert(self, domain: str, client_ip: str, 
                                classification: str, summary: str, suggested_rule: str) -> bool:
        """
        Sends an actionable mobile push notification to Umbette's smartphone via Home Assistant,
        and creates a persistent notification visible under the Home Assistant UI bell icon (Notifiche).
        """
        session = await self.get_session()
        device = await self.device_resolver.resolve(client_ip, session)

        base_ha_url = self.settings.home_assistant.base_url
        headers = {
            "Authorization": f"Bearer {self.settings.home_assistant.token}",
            "Content-Type": "application/json"
        }

        title = f"🛡️ Sentinel: {classification.upper()} Rilevato"
        message = f"{summary}\n\n• Dispositivo: {device.display_name}\n• Dominio: {domain}"

        # 1. Actionable Mobile Push Notification (Companion App)
        mobile_url = f"{base_ha_url}/api/services/notify/{self.settings.home_assistant.notify_service}"
        payload = {
            "title": title,
            "message": message,
            "data": {
                "tag": f"hunter-{domain}",
                "url": "/notifications",
                "clickAction": "/notifications",
                "actions": [
                    {
                        "action": f"BLOCCA_DEVICE::{domain}::{client_ip}",
                        "title": f"Blocca per {device.icon} {device.name}"
                    },
                    {
                        "action": f"BLOCCA_GLOBALE::{domain}",
                        "title": "Blocca per Tutta la Rete"
                    },
                    {
                        "action": f"IGNORA::{domain}",
                        "title": "Ignora (30 giorni)"
                    }
                ]
            }
        }

        notified = False
        try:
            async with session.post(mobile_url, headers=headers, json=payload, timeout=5.0) as resp:
                if resp.status in (200, 201):
                    logger.info(f"Dispatched mobile notification for {domain} on {device.display_name} to {self.settings.home_assistant.notify_service}")
                    notified = True
                else:
                    text = await resp.text()
                    logger.error(f"Failed to send Home Assistant notification: HTTP {resp.status} - {text}")
        except Exception as e:
            logger.error(f"Error dispatching Home Assistant notification: {e}")

        # 2. Persistent Notification (Visible in Home Assistant UI Bell Icon 🔔)
        clean_id = f"hunter_{domain.replace('.', '_')}"
        persistent_url = f"{base_ha_url}/api/services/persistent_notification/create"
        persistent_payload = {
            "notification_id": clean_id,
            "title": title,
            "message": (
                f"### Anomalia DNS Rilevata da Sentinel Core\n\n"
                f"**Diagnosi:** {summary}\n\n"
                f"* **Dispositivo:** {device.icon} **{device.name}** (`{client_ip}`)\n"
                f"* **Dominio:** `{domain}`\n"
                f"* **Classificazione:** `{classification}`\n"
                f"* **Regola Suggerita:** `{suggested_rule}`\n\n"
                f"> *Puoi bloccare o ignorare questo dominio direttamente dalla notifica ricevuta sullo smartphone.*"
            )
        }
        try:
            async with session.post(persistent_url, headers=headers, json=persistent_payload, timeout=5.0) as p_resp:
                if p_resp.status in (200, 201):
                    logger.info(f"Created persistent notification '{clean_id}' in Home Assistant UI")
                else:
                    logger.warning(f"Could not create persistent notification: HTTP {p_resp.status}")
        except Exception as e:
            logger.warning(f"Error creating persistent notification: {e}")

        return notified

    async def send_new_device_alert(self, ip: str, name: str, icon: str, category: str, quarantine: bool = False) -> bool:
        """
        Sends an actionable mobile push notification to Home Assistant companion app
        when an unrecognized device connects to the Wi-Fi / network.
        """
        session = await self.get_session()
        base_ha_url = self.settings.home_assistant.base_url
        headers = {
            "Authorization": f"Bearer {self.settings.home_assistant.token}",
            "Content-Type": "application/json"
        }

        title = f"🔔 Nuovo Dispositivo Wi-Fi: {name}"
        status_note = "In quarantena DNS (nessun nome risolto)" if quarantine else "Accesso Consentito"
        message = (
            f"Un nuovo dispositivo si è collegato alla rete:\n"
            f"• Nome: {icon} {name}\n"
            f"• IP: {ip}\n"
            f"• Categoria: {category}\n"
            f"• Stato Iniziale: {status_note}"
        )

        mobile_url = f"{base_ha_url}/api/services/notify/{self.settings.home_assistant.notify_service}"
        payload = {
            "title": title,
            "message": message,
            "data": {
                "tag": f"sentinel-device-{ip}",
                "url": "/notifications",
                "clickAction": "/notifications",
                "actions": [
                    {
                        "action": f"APPROVA_DEVICE::{ip}",
                        "title": "✅ Approva Dispositivo"
                    },
                    {
                        "action": f"QUARANTENA_DEVICE::{ip}",
                        "title": "⛔ Quarantena DNS"
                    }
                ]
            }
        }

        notified = False
        try:
            async with session.post(mobile_url, headers=headers, json=payload, timeout=5.0) as resp:
                if resp.status in (200, 201):
                    logger.info(f"Dispatched new device push alert for {ip} ({name}) to {mobile_url}")
                    notified = True
                else:
                    logger.warning(f"Failed to dispatch mobile notification: HTTP {resp.status}")
        except Exception as e:
            logger.warning(f"Error dispatching mobile alert: {e}")

        # Also create persistent notification in Home Assistant UI
        clean_id = f"sentinel_device_{ip.replace('.', '_')}"
        persistent_url = f"{base_ha_url}/api/services/persistent_notification/create"
        persistent_payload = {
            "notification_id": clean_id,
            "title": title,
            "message": (
                f"### 🔔 Nuovo Dispositivo Connesso alla Rete\n\n"
                f"* **Dispositivo:** {icon} **{name}** (`{ip}`)\n"
                f"* **Categoria:** `{category}`\n"
                f"* **Stato Admission:** `{status_note}`\n\n"
                f"> *Puoi autorizzare o isolare questo dispositivo dalla notifica sullo smartphone o dalla dashboard di Sentinel.*"
            )
        }
        try:
            async with session.post(persistent_url, headers=headers, json=persistent_payload, timeout=5.0) as p_resp:
                if p_resp.status in (200, 201):
                    logger.info(f"Created persistent notification '{clean_id}' in Home Assistant UI")
        except Exception as e:
            logger.warning(f"Error creating persistent notification: {e}")

        return notified

    async def send_security_alert(
        self,
        title: str,
        message: str,
        markdown_message: str,
        tag: str,
        notification_id: str,
        actions: Optional[List[dict]] = None,
    ) -> bool:
        """
        Dispatches a security audit or access-log intrusion alert to Home Assistant
        (mobile push notification + persistent UI notification).
        """
        session = await self.get_session()
        base_ha_url = self.settings.home_assistant.base_url
        headers = {
            "Authorization": f"Bearer {self.settings.home_assistant.token}",
            "Content-Type": "application/json",
        }

        data_payload = {
            "tag": tag,
            "url": "/notifications",
            "clickAction": "/notifications",
        }
        if actions:
            data_payload["actions"] = actions

        mobile_url = f"{base_ha_url}/api/services/notify/{self.settings.home_assistant.notify_service}"
        payload = {
            "title": title,
            "message": message,
            "data": data_payload,
        }

        notified = False
        try:
            async with session.post(mobile_url, headers=headers, json=payload, timeout=5.0) as resp:
                if resp.status in (200, 201):
                    logger.info(f"Dispatched security alert '{tag}' to {self.settings.home_assistant.notify_service}")
                    notified = True
                else:
                    text = await resp.text()
                    logger.warning(f"Failed to send security mobile alert: HTTP {resp.status} - {text}")
        except Exception as e:
            logger.warning(f"Error sending security mobile alert: {e}")

        persistent_url = f"{base_ha_url}/api/services/persistent_notification/create"
        persistent_payload = {
            "notification_id": notification_id,
            "title": title,
            "message": markdown_message,
        }
        try:
            async with session.post(persistent_url, headers=headers, json=persistent_payload, timeout=5.0) as p_resp:
                if p_resp.status in (200, 201):
                    logger.info(f"Created persistent notification '{notification_id}' in Home Assistant UI")
        except Exception as e:
            logger.warning(f"Error creating persistent security notification: {e}")

        return notified

    # -------------------------------------------------------------
    # 3. Outbound WebSocket Event Subscription (Zero Inbound Ports)
    # -------------------------------------------------------------
    async def listen_ha_websocket(self):
        """
        Maintains an outbound WebSocket connection to Home Assistant listening for mobile action button taps.
        Eliminates the need for inbound webhooks or exposed container ports!
        """
        self._running = True
        ws_url = self.settings.home_assistant.ws_url

        while self._running:
            session = await self.get_session()
            try:
                logger.info(f"Connecting to Home Assistant WebSocket at {ws_url}...")
                # heartbeat: detects half-open connections (HA restart, network blip) instead of hanging forever
                async with session.ws_connect(ws_url, timeout=aiohttp.ClientWSTimeout(ws_close=10.0), heartbeat=30.0) as ws:
                    # 1. Receive auth_required
                    msg = await ws.receive_json()
                    if msg.get("type") != "auth_required":
                        logger.error(f"Unexpected initial WS message: {msg}")
                        await asyncio.sleep(5)
                        continue

                    # 2. Authenticate
                    await ws.send_json({
                        "type": "auth",
                        "access_token": self.settings.home_assistant.token
                    })
                    auth_resp = await ws.receive_json()
                    if auth_resp.get("type") != "auth_ok":
                        logger.error(f"Home Assistant WS authentication failed: {auth_resp}")
                        await asyncio.sleep(10)
                        continue

                    logger.info("Home Assistant WebSocket authenticated successfully.")

                    # 3. Subscribe to mobile_app_notification_action events
                    await ws.send_json({
                        "id": 1,
                        "type": "subscribe_events",
                        "event_type": "mobile_app_notification_action"
                    })
                    sub_resp = await ws.receive_json()
                    logger.info(f"Subscribed to mobile_app_notification_action: {sub_resp}")

                    # 4. Event loop
                    async for msg in ws:
                        if not self._running:
                            break
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = json.loads(msg.data)
                            if data.get("type") == "event":
                                event_data = data.get("event", {}).get("data", {})
                                action = event_data.get("action", "")
                                await self._handle_notification_action(action)
                        elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                            logger.warning(f"WebSocket closed or encountered error: {msg.type}")
                            break

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"WebSocket listener exception: {e}. Reconnecting in 5s...")
                await asyncio.sleep(5)

    async def _handle_notification_action(self, action_str: str):
        """
        Parses action string: ACTION::target[::client_ip]

        Every Home Assistant companion app (and any automation calling fire_event) can emit
        mobile_app_notification_action events, so targets are strictly validated before
        they are turned into AdGuard rules or storage decisions.
        """
        if not action_str or "::" not in action_str:
            return

        parts = action_str.split("::")
        verb = parts[0].strip()
        target = (parts[1] if len(parts) > 1 else "").strip().lower().strip(".")
        client_ip = (parts[2] if len(parts) > 2 else "GLOBAL").strip()

        device_verbs = ("APPROVA_DEVICE", "QUARANTENA_DEVICE")
        domain_verbs = ("BLOCCA_DEVICE", "BLOCCA_GLOBALE", "IGNORA")
        if verb not in device_verbs + domain_verbs + ("IGNORA_ACCESS",):
            return  # Not a Sentinel action (other automations share this event type)

        if verb in device_verbs and not is_valid_client_ip(target):
            logger.warning(f"Rejected mobile action {verb}: invalid device IP {target!r}")
            return
        if verb in domain_verbs:
            if not is_valid_hostname(target):
                logger.warning(f"Rejected mobile action {verb}: invalid domain {target!r}")
                return
            if _is_public_suffix(target):
                logger.warning(f"Rejected mobile action {verb}: refusing to act on public suffix {target!r}")
                return
        if verb == "BLOCCA_DEVICE" and not is_valid_client_ip(client_ip):
            logger.warning(f"Rejected mobile action {verb}: invalid client IP {client_ip!r}")
            return
        if verb == "IGNORA_ACCESS":
            target = parts[1].strip()  # event type keeps its original case
            if not target.replace("_", "").isalnum() or (client_ip != "GLOBAL" and not is_valid_client_ip(client_ip)):
                logger.warning(f"Rejected mobile action {verb}: invalid payload {action_str!r}")
                return

        domain = target
        logger.info(f"Received mobile action: {verb} on target: {domain} (scope: {client_ip})")

        if verb == "APPROVA_DEVICE":
            self.storage.set_device_status(domain, "APPROVED", notes="Approved via mobile notification")
            # Lift a previous quarantine, otherwise the device stays blackholed in AdGuard
            await self.remove_adguard_rule(quarantine_rule(domain))
            logger.info(f"Device {domain} approved via mobile notification")

        elif verb == "QUARANTENA_DEVICE":
            self.storage.set_device_status(domain, "BLOCKED", notes="Quarantined via mobile notification")
            await self.inject_adguard_rule(quarantine_rule(domain))
            logger.info(f"Device {domain} quarantined via mobile notification")

        elif verb == "BLOCCA_DEVICE":
            rule = f"||{domain}^$client={client_ip}"
            self.storage.record_decision(domain, client_ip, "BLOCK", notes="Blocked via mobile app (client)")
            await self.inject_adguard_rule(rule)

        elif verb == "BLOCCA_GLOBALE":
            rule = f"||{domain}^"
            self.storage.record_decision(domain, "GLOBAL", "BLOCK", notes="Blocked via mobile app (global)")
            await self.inject_adguard_rule(rule)

        elif verb == "IGNORA":
            # 30-day snooze
            expires_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)).isoformat()
            # Register apex wildcard allow using PSL-aware extraction to avoid whitelisting entire TLDs
            apex = get_apex_domain(domain)
            self.storage.record_decision(f"*.{apex}", "GLOBAL", "ALLOW", expires_at=expires_at, notes="Whitelisted 30 days via mobile app")
            # The wildcard does not cover the bare apex itself: record it too so it is silenced as well
            self.storage.record_decision(apex, "GLOBAL", "ALLOW", expires_at=expires_at, notes="Whitelisted 30 days via mobile app")
            logger.info(f"Recorded 30-day snooze decision for {apex} and *.{apex} until {expires_at}")

        elif verb == "IGNORA_ACCESS":
            # 30-day snooze for access monitor event (domain holds event_type, client_ip holds source_ip)
            self.storage.set_cooldown(
                f"access:{domain}:{client_ip}",
                "GLOBAL",
                duration_seconds=30 * 86400,
                reason="ACCESS_IGNORED_BY_USER",
            )
            logger.info(f"Recorded 30-day snooze for access event {domain} from {client_ip}")

        # Dismiss persistent notification from Home Assistant UI upon resolution
        if verb in device_verbs:
            clean_id = f"sentinel_device_{domain.replace('.', '_')}"
        elif verb == "IGNORA_ACCESS":
            safe_ip = client_ip.replace(".", "_").replace(":", "_")
            clean_id = f"sentinel_access_{domain.lower()}_{safe_ip}"
        else:
            clean_id = f"hunter_{domain.replace('.', '_')}"
        dismiss_url = f"{self.settings.home_assistant.base_url}/api/services/persistent_notification/dismiss"
        try:
            session = await self.get_session()
            headers = {
                "Authorization": f"Bearer {self.settings.home_assistant.token}",
                "Content-Type": "application/json"
            }
            async with session.post(dismiss_url, headers=headers, json={"notification_id": clean_id}, timeout=3.0):
                pass
            logger.info(f"Dismissed persistent notification '{clean_id}'")
        except Exception as e:
            logger.warning(f"Error dismissing persistent notification: {e}")
