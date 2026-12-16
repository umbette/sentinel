import asyncio
import ipaddress
import logging
import datetime
import re
import time
import urllib.parse
from typing import Optional, List, Dict, Any, Tuple
import aiohttp
from src.config import Settings
from src.storage import StorageEngine
from src.heuristics import HeuristicsEngine
from src.gemini_client import GeminiClassifier
from src.dispatcher import Dispatcher
from src.dynamic_pricing import evaluate_dynamic_pricing_tracker
from src.crypto_shield import (
    ESSENTIAL_TRANSACTION_INFRASTRUCTURE,
    evaluate_crypto_financial_threat,
    evaluate_sterile_chamber_domain,
    sterile_chamber_manager,
)
from src.adguard_rules import is_valid_hostname, quarantine_rule
from src.device_shield import evaluate_device_shield, is_shield_active
from src.ip_intel import ThreatIPIndex, extract_answer_ips
from src.baseline import (
    GENERAL_PURPOSE_CATEGORIES,
    DeviceBaseline,
    NEW_DESTINATION,
    PROFILE_DRIFT,
    device_key_for,
)
from src.guarded_allow import UNEXPECTED_CLIENT, GuardedAlert, GuardedAllowMonitor
from src.alert_exemptions import AlertExemption, find_exemption
from src.breach_watch import BreachWatch
from src.health import health as default_health

logger = logging.getLogger("sentinel.ingestion")

_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(\.\d+)?(.*)$")
# Upper bound of extra querylog pages fetched per poll when traffic outpaces batch_limit
MAX_QUERYLOG_PAGES = 5
# Re-run the device upsert for a client at most this often (each upsert is a SQLite write)
DEVICE_REFRESH_SEC = 60.0
# Shield / IoC alerts for the same (domain, client) are pushed at most once per this period
SHIELD_ALERT_COOLDOWN_SEC = 24 * 3600
NOTIFIED_CACHE_TTL_SEC = 3600.0
HISTORY_PRUNE_INTERVAL_SEC = 24 * 3600
BASELINE_BOOTSTRAP_CHECKPOINT = "baseline_bootstrapped"
BASELINE_BOOTSTRAP_PAGE_SIZE = 1000
_DOCKER_NET = ipaddress.ip_network("172.16.0.0/12")


def is_lan_client(client_ip: str) -> bool:
    """True for addresses of physical LAN / VPN clients (not loopback, link-local or Docker bridges)."""
    try:
        parsed = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    return not (
        parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_unspecified
        or parsed in _DOCKER_NET
    )



def parse_querylog_time(value: Any) -> Optional[datetime.datetime]:
    """
    Parses AdGuard RFC3339 timestamps (nanosecond precision, local UTC offset) into aware datetimes.
    Plain string comparison is wrong across DST changes and when the checkpoint was written in UTC.
    """
    if not value:
        return None
    m = _TS_RE.match(str(value).strip().replace("Z", "+00:00"))
    if not m:
        return None
    base, frac, tz = m.groups()
    frac = (frac or "")[:7]  # '.' + at most 6 digits (microseconds)
    try:
        dt = datetime.datetime.fromisoformat(f"{base}{frac}{tz}")
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt

class IngestionWorker:
    def __init__(self, settings: Settings, storage: StorageEngine, 
                 heuristics: HeuristicsEngine, gemini: GeminiClassifier, 
                 dispatcher: Dispatcher,
                 ip_intel: Optional[ThreatIPIndex] = None,
                 baseline: Optional[DeviceBaseline] = None,
                 guarded: Optional[GuardedAllowMonitor] = None,
                 exemptions: Optional[List[AlertExemption]] = None,
                 breach_watch: Optional[BreachWatch] = None):
        self.settings = settings
        self.storage = storage
        self.heuristics = heuristics
        self.gemini = gemini
        self.dispatcher = dispatcher
        self.ip_intel = ip_intel or ThreatIPIndex()
        self.baseline = baseline
        self.guarded = guarded
        self.exemptions: List[AlertExemption] = exemptions or []
        self.breach_watch = breach_watch or BreachWatch()
        self.health = default_health
        self._running = False
        # In-memory recent notification cache: domain -> timestamp to avoid alert storm
        self._notified_cache: Dict[str, float] = {}
        self._triage_queue: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._triage_workers: List[asyncio.Task] = []
        self._inflight_domains: set[str] = set()
        # Anti-DGA-flood fuse: client_ip -> list of (timestamp, domain)
        self._dga_flood_buckets: Dict[str, List[tuple]] = {}
        # client_ip -> (monotonic ts of last upsert, device record)
        self._device_seen: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._last_history_prune = 0.0
        self._bootstrap_task: Optional[asyncio.Task] = None

    async def _triage_worker(self, worker_id: int):
        """Asynchronous worker evaluating flagged DNS anomalies via Gemini without blocking AdGuard polling."""
        while True:
            task_item = await self._triage_queue.get()
            domain = task_item.get("domain", "")
            try:
                await self._triage_candidate(**task_item)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error(f"Triage worker-{worker_id} error for {domain}: {exc}")
            finally:
                self._inflight_domains.discard(domain)
                self._triage_queue.task_done()

    async def run(self):
        self._running = True
        logger.info("Starting IngestionWorker polling loop...")
        self._triage_workers = [
            asyncio.create_task(self._triage_worker(i), name=f"GeminiTriageWorker-{i}")
            for i in range(2)
        ]

        auth = aiohttp.BasicAuth(self.settings.adguard.username, self.settings.adguard.password)
        base_url = self.settings.adguard.base_url
        poll_interval = self.settings.adguard.poll_interval_sec
        batch_limit = self.settings.adguard.batch_limit
        self.health.register("adguard_querylog", max(120.0, poll_interval * 10))

        # Security check: warn if BasicAuth is transmitted over unencrypted HTTP on non-loopback network
        if base_url.startswith("http://") and not any(h in base_url for h in ("127.0.0.1", "localhost", "[::1]")):
            logger.warning(
                f"[SECURITY WARNING] AdGuard connection ({base_url}) transmits BasicAuth credentials over plain HTTP. "
                f"If AdGuard is hosted on a separate host, use HTTPS to protect credentials from network sniffing."
            )

        # Initialize high-water mark if not set
        checkpoint = self.storage.get_checkpoint("last_query_time")
        if not checkpoint:
            checkpoint = datetime.datetime.now(datetime.timezone.utc).isoformat()
            self.storage.set_checkpoint("last_query_time", checkpoint)
            logger.info(f"Initialized high-water mark checkpoint to: {checkpoint}")

        last_cleanup = datetime.datetime.now(datetime.timezone.utc)

        try:
            self._exclude_general_purpose_devices()
        except Exception as exc:
            logger.warning(f"Could not classify devices for the baseline: {exc}")

        baseline_cfg = getattr(self.settings, "baseline", None)
        if (
            self.baseline is not None
            and self.baseline.enabled
            and baseline_cfg is not None
            and baseline_cfg.bootstrap_from_querylog
            and not self.storage.get_checkpoint(BASELINE_BOOTSTRAP_CHECKPOINT)
        ):
            self._bootstrap_task = asyncio.create_task(
                self.bootstrap_baseline(auth, base_url), name="BaselineBootstrap"
            )

        try:
            while self._running:
                try:
                    session = await self.dispatcher.get_session()
                    # Query the latest entries from AdGuard querylog (forward ingestion)
                    entries = await self._fetch_new_querylog_entries(session, auth, base_url, batch_limit)
                    if entries is not None:
                        await self._process_entries(entries)
                        self.health.ok("adguard_querylog")
                    else:
                        self.health.fail("adguard_querylog", "AdGuard querylog unavailable")

                    # Periodic maintenance every 10 minutes
                    now = datetime.datetime.now(datetime.timezone.utc)
                    if (now - last_cleanup).total_seconds() > self.settings.heuristics.cleanup_interval_sec:
                        await self._run_maintenance()
                        last_cleanup = now

                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Error in ingestion polling cycle: {e}")
                    self.health.fail("adguard_querylog", f"{type(e).__name__}: {e}")

                await asyncio.sleep(poll_interval)
        finally:
            if self._bootstrap_task is not None and not self._bootstrap_task.done():
                self._bootstrap_task.cancel()
                await asyncio.gather(self._bootstrap_task, return_exceptions=True)
            for w in self._triage_workers:
                w.cancel()
            if self._triage_workers:
                await asyncio.gather(*self._triage_workers, return_exceptions=True)
            self._triage_workers = []

    async def _fetch_new_querylog_entries(
        self, session: aiohttp.ClientSession, auth: aiohttp.BasicAuth, base_url: str, batch_limit: int
    ) -> Optional[List[Dict[str, Any]]]:
        """
        Fetches querylog entries newer than the checkpoint. When a full page is still newer than the
        checkpoint (traffic burst > batch_limit per poll), older pages are followed via ``older_than``
        so bursts are not silently dropped. Returns None on HTTP failure.
        """
        checkpoint_dt = parse_querylog_time(self.storage.get_checkpoint("last_query_time"))
        collected: List[Dict[str, Any]] = []
        older_than = ""
        for _page in range(MAX_QUERYLOG_PAGES):
            url = f"{base_url}/control/querylog?limit={batch_limit}"
            if older_than:
                # RFC3339 offsets contain '+', which would decode to a space if left unencoded
                url += f"&older_than={urllib.parse.quote(older_than, safe=':')}"
            async with session.get(url, auth=auth, timeout=10.0) as resp:
                if resp.status != 200:
                    logger.warning(f"AdGuard querylog returned HTTP {resp.status}")
                    return collected or None
                data = await resp.json()
            page = data.get("data") or []
            collected.extend(page)
            if len(page) < batch_limit or checkpoint_dt is None:
                break
            oldest = data.get("oldest") or page[-1].get("time") or ""
            oldest_dt = parse_querylog_time(oldest)
            if not oldest or oldest_dt is None or oldest_dt <= checkpoint_dt:
                break
            older_than = oldest
        else:
            logger.warning(
                f"Querylog backlog exceeds {MAX_QUERYLOG_PAGES * batch_limit} entries per poll; oldest entries skipped."
            )
        return collected

    def _is_general_purpose(self, device_record: Optional[Dict[str, Any]]) -> bool:
        """Phone / tablet / computer, from the stored category or (stored labels may be stale) the hostname."""
        record = device_record or {}
        if (record.get("category") or "") in GENERAL_PURPOSE_CATEGORIES:
            return True
        resolver = getattr(self.dispatcher, "device_resolver", None)
        hostname = record.get("hostname") or ""
        if resolver is None or not hostname or not hasattr(resolver, "categorize_device"):
            return False
        try:
            return resolver.categorize_device(hostname)[1] in GENERAL_PURPOSE_CATEGORIES
        except Exception:
            return False

    def _exclude_general_purpose_devices(self) -> None:
        """Startup sweep: general-purpose devices are never profiled (see GENERAL_PURPOSE_CATEGORIES)."""
        if self.baseline is None or not self.baseline.enabled:
            return
        for device in self.storage.get_devices():
            ip = device.get("ip") or ""
            if is_lan_client(ip) and self._is_general_purpose(device):
                self.baseline.exclude(device_key_for(ip, device), f"general-purpose device ({device.get('hostname') or ip})")

    async def bootstrap_baseline(self, auth: aiohttp.BasicAuth, base_url: str) -> int:
        """
        One-shot: seeds every known device's destination baseline from AdGuard's querylog history
        (up to its retention, typically 30 days), so stable devices are monitored from day one
        instead of after a fresh learning window. Returns the number of destinations learned.
        """
        if self.baseline is None:
            return 0
        cfg = self.settings.baseline
        max_pages = max(1, int(cfg.bootstrap_max_pages_per_device))
        learned = 0
        self.baseline.bootstrapping = True
        try:
            for device in self.storage.get_devices():
                ip = device.get("ip") or ""
                if not is_lan_client(ip):
                    continue
                key = device_key_for(ip, device)
                older_than = ""
                for _page in range(max_pages):
                    session = await self.dispatcher.get_session()
                    url = (
                        f"{base_url}/control/querylog?limit={BASELINE_BOOTSTRAP_PAGE_SIZE}"
                        f"&search={urllib.parse.quote(ip)}"
                    )
                    if older_than:
                        url += f"&older_than={urllib.parse.quote(older_than, safe=':')}"
                    async with session.get(url, auth=auth, timeout=30.0) as resp:
                        if resp.status != 200:
                            raise RuntimeError(f"querylog HTTP {resp.status}")
                        data = await resp.json()
                    page = data.get("data") or []
                    for idx, entry in enumerate(page):
                        if idx and idx % 100 == 0:
                            # The container is CPU-capped: yield so live polling, the HA websocket and
                            # API timeouts are not starved by this background parse
                            await asyncio.sleep(0)
                        # search= is a substring match (192.168.1.1 also matches .10-.19): keep exact client only
                        if entry.get("client") != ip or entry.get("reason") != "NotFilteredNotFound":
                            continue
                        name = ((entry.get("question") or {}).get("name") or "").lower().strip(".")
                        t_dt = parse_querylog_time(entry.get("time"))
                        if not name or t_dt is None or not is_valid_hostname(name):
                            continue
                        apex = self.heuristics.get_public_apex(name)
                        if apex:
                            self.baseline.learn(key, apex, t_dt.timestamp())
                            learned += 1
                    # AdGuard scans the log in bounded windows: short pages are normal, only an
                    # empty/unchanged cursor marks the end of the retained history.
                    oldest = data.get("oldest") or ""
                    if not oldest or oldest == older_than:
                        break
                    older_than = oldest
                    await asyncio.sleep(0.5)  # be gentle with AdGuard
                await asyncio.sleep(0)
        except asyncio.CancelledError:
            self.baseline.finalize()
            raise
        except Exception as exc:
            # Partial data is still useful; the bootstrap is retried at the next start
            logger.warning(f"Baseline bootstrap interrupted: {exc}")
            self.baseline.finalize()
            return learned
        self.baseline.finalize()
        self.storage.set_checkpoint(BASELINE_BOOTSTRAP_CHECKPOINT, datetime.datetime.now(datetime.timezone.utc).isoformat())
        logger.info(f"Baseline bootstrap complete: {learned} historical queries learned from AdGuard querylog.")
        return learned

    async def _run_maintenance(self) -> None:
        """Periodic housekeeping: rate buckets, expired decisions, in-memory caches, stale sterile rules, history."""
        self.heuristics.cleanup_stale_buckets()
        pruned = self.storage.cleanup_expired_decisions()
        pruned_cd = self.storage.cleanup_expired_cooldowns()
        if pruned or pruned_cd:
            logger.info(f"Periodic maintenance: pruned {pruned} expired decisions and {pruned_cd} expired cooldowns.")

        now_ts = time.time()
        self._notified_cache = {
            k: ts for k, ts in self._notified_cache.items() if (now_ts - ts) < NOTIFIED_CACHE_TTL_SEC
        }
        self._dga_flood_buckets = {
            ip: [(ts, d) for ts, d in bucket if (now_ts - ts) <= 60.0]
            for ip, bucket in self._dga_flood_buckets.items()
            if any((now_ts - ts) <= 60.0 for ts, _ in bucket)
        }
        mono = time.monotonic()
        self._device_seen = {
            ip: v for ip, v in self._device_seen.items() if (mono - v[0]) < DEVICE_REFRESH_SEC
        }

        # Lift per-domain blackhole rules of Sterile Chamber sessions that expired on their own
        for client_ip, rules in sterile_chamber_manager.collect_expired_rules().items():
            for rule in rules:
                await self.dispatcher.remove_adguard_rule(rule)
            if rules:
                logger.info(f"Sterile Chamber expired for {client_ip}: lifted {len(rules)} temporary block rules.")

        if (now_ts - self._last_history_prune) >= HISTORY_PRUNE_INTERVAL_SEC:
            self._last_history_prune = now_ts
            retention = int(getattr(self.settings.storage, "retention_days", 90))
            removed = self.storage.prune_history(retention)
            if removed:
                logger.info(f"History retention ({retention}d): pruned {removed}")

    def _shield_alert_allowed(self, domain: str, client_ip: str, kind: str) -> bool:
        """Persistent (restart-proof) 24h throttle for shield / IoC push alerts on the same domain+client."""
        key = f"shield_alert:{kind}:{domain}"
        if self.storage.is_in_cooldown(key, client_ip):
            return False
        self.storage.set_cooldown(key, client_ip, duration_seconds=SHIELD_ALERT_COOLDOWN_SEC, reason=kind)
        return True

    async def _process_entries(self, entries: List[Dict[str, Any]]):
        if not entries:
            return

        current_checkpoint = self.storage.get_checkpoint("last_query_time")
        checkpoint_dt = parse_querylog_time(current_checkpoint)
        newest_timestamp = current_checkpoint
        newest_dt = checkpoint_dt

        # Keep only entries newer than the checkpoint, sorted chronologically (oldest to newest)
        valid_entries = []
        seen_keys = set()
        for e in entries:
            t_dt = parse_querylog_time(e.get("time"))
            if t_dt is None or (checkpoint_dt is not None and t_dt <= checkpoint_dt):
                continue
            dedupe_key = (e.get("time"), e.get("client"), (e.get("question") or {}).get("name"))
            if dedupe_key in seen_keys:  # overlapping pages
                continue
            seen_keys.add(dedupe_key)
            valid_entries.append((t_dt, e))

        valid_entries.sort(key=lambda x: x[0])

        # Privacy report counters, flushed in one transaction per poll
        traffic: Dict[Tuple[str, str], List[int]] = {}
        blocked_apex: Dict[Tuple[str, str, str], int] = {}
        await self._analyse_entries(valid_entries, traffic, blocked_apex)
        # Flushed only on success, right before the checkpoint advances: a batch that fails is
        # re-processed by the next poll and therefore never counted twice.
        self.storage.add_traffic({k: (v[0], v[1]) for k, v in traffic.items()}, blocked_apex)

        for t_dt, entry in valid_entries:
            if newest_dt is None or t_dt > newest_dt:
                newest_dt = t_dt
                newest_timestamp = entry.get("time")

        # Update high-water mark
        if newest_timestamp and newest_timestamp != current_checkpoint:
            self.storage.set_checkpoint("last_query_time", newest_timestamp)

    def _count_traffic(self, t_dt: datetime.datetime, entry: Dict[str, Any],
                       traffic: Dict[Tuple[str, str], List[int]],
                       blocked_apex: Dict[Tuple[str, str, str], int]) -> None:
        client_ip = entry.get("client", "")
        if not is_lan_client(client_ip):
            return
        day = t_dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d")
        counters = traffic.setdefault((day, client_ip), [0, 0])
        counters[0] += 1
        if str(entry.get("reason", "")).startswith("Filtered"):
            counters[1] += 1
            name = ((entry.get("question") or {}).get("name") or "").lower().strip(".")
            if name and is_valid_hostname(name):
                key = (day, client_ip, self.heuristics.get_apex(name))
                blocked_apex[key] = blocked_apex.get(key, 0) + 1

    async def _send_guarded_alert(self, alert: "GuardedAlert") -> None:
        if not is_valid_hostname(alert.domain):
            return
        cached = self._device_seen.get(alert.client_ip)
        device = ((cached[1] if cached else None) or self.storage.get_device(alert.client_ip) or {}).get("hostname") or alert.client_ip
        if alert.kind == UNEXPECTED_CLIENT:
            why = (f"{device} ({alert.client_ip}) ha contattato {alert.domain}, sbloccato solo per l'app "
                   f"\"{alert.rule}\" su altri dispositivi (le liste di sicurezza lo bloccano per questo dispositivo).")
        else:
            why = (f"{device} ({alert.client_ip}) ha usato {alert.domain}, sbloccato per l'app \"{alert.rule}\", "
                   f"senza che l'app fosse in uso. È il comportamento di malware che scaricano codice da nodi pubblici: "
                   f"se non stavi usando l'app, togli l'eccezione da AdGuard e controlla il dispositivo.")
        logger.warning(f"🛡️ GUARDED ALLOWLIST ({alert.kind}): {alert.domain} from {alert.client_ip} [{alert.rule}]")
        safe_id = re.sub(r"[^a-z0-9_]", "_", f"{alert.rule}_{alert.client_ip}_{alert.kind}".lower())
        await self.dispatcher.send_security_alert(
            title="🛡️ Eccezione sorvegliata usata in modo anomalo",
            message=why,
            markdown_message=f"### 🛡️ Eccezione sorvegliata\n\n{why}",
            tag="sentinel_guarded_allow",
            notification_id=f"sentinel_guarded_{safe_id}"[:120],
        )

    async def _analyse_entries(self, valid_entries, traffic, blocked_apex) -> None:
        for t_dt, entry in valid_entries:
            self._count_traffic(t_dt, entry, traffic, blocked_apex)

            # Guarded allowlist sees every query, allowlisted ones included (that is what it watches)
            if self.guarded is not None and self.guarded.enabled:
                g_alert = self.guarded.observe(
                    t_dt.timestamp(), entry.get("client", ""), (entry.get("question") or {}).get("name", "")
                )
                if g_alert is not None:
                    await self._send_guarded_alert(g_alert)

            # Only inspect queries that weren't already blocked by static lists
            reason = entry.get("reason", "")
            if reason != "NotFilteredNotFound":
                continue

            q = entry.get("question", {})
            domain = q.get("name", "").lower().strip(".")
            client_ip = entry.get("client", "")

            if not domain or not client_ip:
                continue
            # Raw query names are attacker-controlled bytes: only well-formed hostnames are analysed,
            # since they may end up embedded in AdGuard rules and notification actions.
            if not is_valid_hostname(domain):
                continue

            # 0. Track device & Zero-Trust admission control (Only for physical LAN clients)
            is_lan = is_lan_client(client_ip)

            dev_info = None
            cached_device = self._device_seen.get(client_ip)
            if is_lan and cached_device and (time.monotonic() - cached_device[0]) < DEVICE_REFRESH_SEC:
                # Device already registered moments ago: only re-check a quarantined device's rule
                if cached_device[1].get("approval_status") == "BLOCKED":
                    await self._reenforce_quarantine(client_ip)
            elif is_lan:
                session = await self.dispatcher.get_session()
                dev_info = await self.dispatcher.device_resolver.resolve(client_ip, session)
                mac = getattr(dev_info, "mac", "") or ""
                is_static = bool(getattr(dev_info, "is_known_static", False))
                admission_enabled = bool(getattr(self.settings, "admission", None) and self.settings.admission.enabled)
                default_status = "APPROVED" if (is_static or not admission_enabled) else "PENDING"

                is_new, device_record = self.storage.upsert_device(
                    ip=client_ip,
                    mac=mac,
                    hostname=dev_info.name,
                    category=dev_info.device_type,
                    icon=dev_info.icon,
                    default_status=default_status
                )
                self._device_seen[client_ip] = (time.monotonic(), device_record)
                if is_new and not is_static:
                    logger.info(f"🔔 New network device detected: {client_ip} ({dev_info.name})")
                    alert_identity = mac or (dev_info.name if dev_info.name != client_ip else client_ip)
                    alert_key = f"device_alert:{alert_identity}"
                    if (
                        getattr(self.settings, "admission", None)
                        and self.settings.admission.notify_on_new_device
                        and not self.storage.is_in_cooldown(alert_key, "GLOBAL")
                    ):
                        await self.dispatcher.send_new_device_alert(
                            ip=client_ip,
                            name=dev_info.name,
                            icon=dev_info.icon,
                            category=dev_info.device_type,
                            quarantine=self.settings.admission.quarantine_unapproved
                        )
                        self.storage.set_cooldown(alert_key, "GLOBAL", duration_seconds=86400, reason="DEVICE_ALERT")
                    if admission_enabled and self.settings.admission.quarantine_unapproved:
                        await self.dispatcher.inject_adguard_rule(quarantine_rule(client_ip))
                elif device_record.get("approval_status") == "BLOCKED":
                    # Re-enforce quarantine if a blocked device changed DHCP IP
                    await self._reenforce_quarantine(client_ip)

            # 0.5 Per-device destination baseline: learn every destination, report new ones of stable devices
            baseline_event = None
            if is_lan and self.baseline is not None and self.baseline.enabled:
                public_apex = self.heuristics.get_public_apex(domain)
                if public_apex:
                    cached = self._device_seen.get(client_ip)
                    record = cached[1] if cached else None
                    key = device_key_for(client_ip, record)
                    if dev_info is not None and self._is_general_purpose(record):
                        # dev_info set = the device record was just refreshed (at most once a minute)
                        self.baseline.exclude(key, f"general-purpose device ({(record or {}).get('hostname') or client_ip})")
                    baseline_event = self.baseline.observe(key, public_apex, now=t_dt.timestamp())
                    if baseline_event is not None and self.heuristics.is_known_benign(public_apex):
                        baseline_event = None  # universal CDNs / platforms: learned, never reported
                    if baseline_event is not None:
                        self.storage.record_baseline_event(
                            t_dt.timestamp(), key, client_ip, domain, public_apex, baseline_event.kind
                        )

            # 1. Check existing decisions (whitelists / blocks)
            decision = self.storage.match_decision(domain, client_ip)
            if decision:
                # Already handled by prior human approval / whitelist
                continue

            # 1.5 Enforce Active Stanza Sterile (SPEC-024): blackhole non-authorized traffic for shielded IP
            sterile_ok, sterile_reason = evaluate_sterile_chamber_domain(client_ip, domain)
            if not sterile_ok:
                sterile_rule = f"||{domain}^$client={client_ip}"
                await self.dispatcher.inject_adguard_rule(sterile_rule)
                sterile_chamber_manager.record_injected_rule(client_ip, sterile_rule)
                now_ts = datetime.datetime.now().timestamp()
                if (now_ts - self._notified_cache.get(f"sterile:{client_ip}:{domain}", 0)) >= 300:
                    self._notified_cache[f"sterile:{client_ip}:{domain}"] = now_ts
                    logger.warning(f"🔒 STANZA STERILE BLOCK: {domain} from {client_ip}")
                    await self.dispatcher.send_mobile_alert(
                        domain=domain,
                        client_ip=client_ip,
                        classification="STERILE_CHAMBER_BLOCK",
                        summary=f"🔒 {sterile_reason}",
                        suggested_rule=f"||{domain}^$client={client_ip}"
                    )
                continue

            # 1.7 Lookalikes of services that recently leaked the user's data (targeted phishing)
            breach_match = self.breach_watch.check(domain)
            if breach_match:
                if self._shield_alert_allowed(domain, client_ip, "breach"):
                    logger.warning(
                        f"🎣 BREACH LOOKALIKE: {domain} from {client_ip} imitates {breach_match.service}"
                    )
                    await self.dispatcher.send_mobile_alert(
                        domain=domain,
                        client_ip=client_ip,
                        classification="BREACH_PHISHING",
                        summary=(
                            f"🎣 Possibile truffa dopo la violazione dei dati di {breach_match.service} "
                            f"(dal {breach_match.since.strftime('%d/%m/%Y')}): {domain} usa il suo nome ma non è "
                            f"un suo dominio ufficiale. Non inserire dati né pagare: apri il sito ufficiale a mano."
                        ),
                        suggested_rule=f"||{domain}^",
                    )
                continue

            # 2. Check Crypto Vault & Financial Threat (High Priority)
            crypto_match = evaluate_crypto_financial_threat(domain) if is_shield_active("crypto_vault") else None
            if crypto_match:
                now_ts = datetime.datetime.now().timestamp()
                if (now_ts - self._notified_cache.get(domain, 0)) >= 600 and self._shield_alert_allowed(domain, client_ip, "crypto"):
                    self._notified_cache[domain] = now_ts
                    logger.warning(f"🚨 CRYPTO / FINANCIAL THREAT DETECTED: {domain} from {client_ip} ({crypto_match.threat_type})")
                    await self.dispatcher.send_mobile_alert(
                        domain=domain,
                        client_ip=client_ip,
                        classification="CRYPTO_FINANCIAL_ALERT",
                        summary=f"🚨 {crypto_match.description}",
                        suggested_rule=f"||{domain}^"
                    )
                continue

            # 3. Check Anti-Dynamic Pricing & Cross-App Fingerprinting
            pricing_match = evaluate_dynamic_pricing_tracker(domain) if is_shield_active("dynamic_pricing") else None
            if pricing_match:
                now_ts = datetime.datetime.now().timestamp()
                if (now_ts - self._notified_cache.get(domain, 0)) >= 600 and self._shield_alert_allowed(domain, client_ip, "pricing"):
                    self._notified_cache[domain] = now_ts
                    logger.info(f"🛡️ Dynamic pricing tracker intercepted: {domain} from {client_ip} ({pricing_match.tracker_name})")
                    await self.dispatcher.send_mobile_alert(
                        domain=domain,
                        client_ip=client_ip,
                        classification="DYNAMIC_PRICING",
                        summary=f"🛡️ {pricing_match.tracker_name}: {pricing_match.description}",
                        suggested_rule=f"||{domain}^$client={client_ip}"
                    )
                continue

            # 4. Check Specialized Device Privacy & Diagnostic Shields
            device_match = evaluate_device_shield(domain)
            if device_match:
                exemption = find_exemption(self.exemptions, client_ip, domain)
                if exemption is not None:
                    logger.debug(f"Device Shield alert silenced: {domain} from {client_ip} [{exemption.name}]")
                    continue
                now_ts = datetime.datetime.now().timestamp()
                if (now_ts - self._notified_cache.get(domain, 0)) >= 600 and self._shield_alert_allowed(domain, client_ip, "device"):
                    self._notified_cache[domain] = now_ts
                    logger.info(f"🛡️ Device Shield alert: {domain} from {client_ip} ({device_match.shield_type})")
                    await self.dispatcher.send_mobile_alert(
                        domain=domain,
                        client_ip=client_ip,
                        classification=device_match.shield_type,
                        summary=f"🛡️ {device_match.description}",
                        suggested_rule=f"||{domain}^$client={client_ip}"
                    )
                continue

            # 4.5 Passive DNS Answer Correlation against High-Confidence Malicious IPs / C2 CIDRs
            if (
                self.ip_intel
                and self.ip_intel.total_entries > 0
                and domain not in ESSENTIAL_TRANSACTION_INFRASTRUCTURE
                and not any(domain.endswith(f".{safe}") for safe in ESSENTIAL_TRANSACTION_INFRASTRUCTURE)
            ):
                resolved_ips = extract_answer_ips(entry)
                matched_ip_threat = None
                for resolved_ip in resolved_ips:
                    candidate_match = self.ip_intel.match_ip(resolved_ip)
                    if candidate_match is not None:
                        matched_ip_threat = candidate_match
                        break

                if matched_ip_threat is not None:
                    now_ts = datetime.datetime.now().timestamp()
                    cache_key = f"ip_correl:{domain}:{matched_ip_threat.ip}"
                    if (now_ts - self._notified_cache.get(cache_key, 0)) >= 600:
                        self._notified_cache[cache_key] = now_ts
                        summary = (
                            f"🚨 Risoluzione DNS verso IP malevolo {matched_ip_threat.ip} "
                            f"(match: {matched_ip_threat.matched_ioc}, feed: {matched_ip_threat.source}, family: {matched_ip_threat.family})."
                        )
                        logger.warning(f"MALICIOUS IP RESOLUTION: {domain} -> {matched_ip_threat.ip} from {client_ip}")
                        self.storage.record_candidate(
                            domain=domain,
                            client_ip=client_ip,
                            entropy=0.0,
                            classification="MALICIOUS_IP_RESOLUTION",
                            summary=summary,
                            status="NOTIFIED",
                        )
                        await self.dispatcher.send_mobile_alert(
                            domain=domain,
                            client_ip=client_ip,
                            classification="MALICIOUS_IP_RESOLUTION",
                            summary=summary,
                            suggested_rule=f"||{domain}^$client={client_ip}",
                        )
                    continue

            # 5. Track rate burst
            is_burst, burst_count = self.heuristics.record_query_and_check_burst(client_ip, domain)

            # 5. Evaluate multi-label entropy
            is_dga, entropy, flagged_label = self.heuristics.evaluate_entropy(domain)

            if is_dga or is_burst or baseline_event is not None:
                # Check persistent SQLite cooldown (e.g. previously evaluated as benign or already notified telemetry)
                if self.storage.is_in_cooldown(domain, client_ip):
                    continue

                apex = self.heuristics.get_apex(domain) if hasattr(self.heuristics, "get_apex") else domain
                burst_cooldown_key = f"burst_apex:{apex}"
                if (
                    is_burst
                    and not is_dga
                    and baseline_event is None
                    and self.storage.is_in_cooldown(burst_cooldown_key, client_ip)
                ):
                    continue

                # Debounce notifications (10 minutes per domain)
                now_ts = datetime.datetime.now().timestamp()
                last_alert = self._notified_cache.get(domain, 0)
                if (now_ts - last_alert) < 600 or domain in self._inflight_domains:
                    continue
                self._notified_cache[domain] = now_ts

                # Anti-DGA-flood fuse: prevent a compromised client from burning Gemini quota
                if is_dga:
                    if self.storage.is_in_cooldown("dga_flood", client_ip):
                        continue
                    bucket = [
                        (ts, d)
                        for ts, d in self._dga_flood_buckets.get(client_ip, [])
                        if (now_ts - ts) <= 60.0
                    ]
                    if all(d != domain for _, d in bucket):
                        bucket.append((now_ts, domain))
                    self._dga_flood_buckets[client_ip] = bucket
                    if len(bucket) >= 5:
                        logger.warning(
                            f"🚨 DGA FLOOD DETECTED from {client_ip} ({len(bucket)} distinct DGA domains in 60s). Engaging Gemini quota fuse."
                        )
                        self.storage.set_cooldown("dga_flood", client_ip, duration_seconds=600, reason="DGA_FLOOD_FUSE")
                        self.storage.record_candidate(
                            domain=domain,
                            client_ip=client_ip,
                            entropy=entropy,
                            classification="DGA_FLOOD",
                            summary=f"Rilevato flood DGA ({len(bucket)} domini casuali in 60s) da {client_ip}. Fuse anti-consumo AI attivato.",
                            status="NOTIFIED",
                        )
                        await self.dispatcher.send_mobile_alert(
                            domain=domain,
                            client_ip=client_ip,
                            classification="DGA_FLOOD",
                            summary=f"🚨 Flood DGA rilevato ({len(bucket)} domini algoritmici in 60s da {client_ip}). Possibile malware attivo.",
                            suggested_rule=quarantine_rule(client_ip),
                        )
                        continue

                logger.info(
                    f"Flagged anomaly: domain={domain}, client={client_ip}, DGA={is_dga} (H={entropy}), "
                    f"Burst={is_burst} ({burst_count} req), Baseline={baseline_event.kind if baseline_event else '-'}"
                )

                if dev_info is None:
                    session = await self.dispatcher.get_session()
                    dev_info = await self.dispatcher.device_resolver.resolve(client_ip, session)

                triage_payload = {
                    "domain": domain,
                    "client_ip": client_ip,
                    "entropy": entropy,
                    "burst_count": burst_count,
                    "is_dga": is_dga,
                    "is_burst": is_burst,
                    "burst_cooldown_key": burst_cooldown_key,
                    "device_name": getattr(dev_info, "name", ""),
                    "device_category": getattr(dev_info, "device_type", ""),
                }
                if baseline_event is not None:
                    triage_payload["trigger"] = baseline_event.kind
                    triage_payload["baseline_context"] = (
                        f"Device normally contacts {baseline_event.profile_size} registrable domains, e.g. "
                        f"{', '.join(baseline_event.sample_domains) or 'n/a'}. "
                        f"First-ever contact with: {baseline_event.apex}."
                    )

                if self._triage_workers:
                    try:
                        self._inflight_domains.add(domain)
                        self._triage_queue.put_nowait(triage_payload)
                    except asyncio.QueueFull:
                        self._inflight_domains.discard(domain)
                        logger.warning(f"Gemini triage queue full; skipping {domain}")
                else:
                    await self._triage_candidate(**triage_payload)

    async def _reenforce_quarantine(self, client_ip: str) -> None:
        """Re-applies the quarantine rule of a BLOCKED device (e.g. after a DHCP IP change), at most every 5 min."""
        key = f"quarantine:{client_ip}"
        now_ts = time.time()
        if (now_ts - self._notified_cache.get(key, 0)) >= 300:
            # The cached record may be stale: never re-quarantine a device the user just approved
            current = self.storage.get_device(client_ip)
            if not current or current.get("approval_status") != "BLOCKED":
                self._device_seen.pop(client_ip, None)
                return
            self._notified_cache[key] = now_ts
            await self.dispatcher.inject_adguard_rule(quarantine_rule(client_ip))

    async def _triage_candidate(
        self,
        domain: str,
        client_ip: str,
        entropy: float,
        burst_count: int,
        is_dga: bool,
        is_burst: bool,
        burst_cooldown_key: str,
        device_name: str = "",
        device_category: str = "",
        trigger: str = "",
        baseline_context: str = "",
    ):
        """Records, classifies via Gemini, and dispatches alerts/cooldowns for a flagged domain."""
        candidate_id = self.storage.record_candidate(
            domain=domain,
            client_ip=client_ip,
            entropy=entropy,
            status="PENDING",
        )

        audit = await self.gemini.classify_domain(
            domain=domain,
            client_ip=client_ip,
            entropy=entropy,
            burst_count=burst_count,
            is_dga=is_dga,
            device_name=device_name,
            device_category=device_category,
            trigger=trigger,
            baseline_context=baseline_context,
        )

        # If BENIGN or low risk (< 0.40), dismiss once with 30-day cooldown to eliminate daily noise
        if audit.classification == "BENIGN" or audit.risk_score < 0.40:
            logger.info(f"Dismissing benign candidate with 30d cooldown: {domain} (risk={audit.risk_score})")
            self.storage.update_candidate_status(candidate_id, "DISMISSED", classification=audit.classification, summary=audit.summary)
            self.storage.set_cooldown(domain, client_ip, duration_seconds=30 * 86400, reason="BENIGN")
            if is_burst and not is_dga:
                self.storage.set_cooldown(burst_cooldown_key, client_ip, duration_seconds=30 * 86400, reason="BENIGN_BURST")
            return

        summary = audit.summary
        if trigger == NEW_DESTINATION:
            summary = f"🆕 Prima connessione di {device_name or client_ip} verso questo dominio. {summary}"
        elif trigger == PROFILE_DRIFT:
            summary = f"⚠️ {device_name or client_ip} sta contattando molte destinazioni nuove oggi. {summary}"

        # Only send interactive Home Assistant push notification once for actionable threats / telemetry
        notified = await self.dispatcher.send_mobile_alert(
            domain=domain,
            client_ip=client_ip,
            classification=audit.classification,
            summary=summary,
            suggested_rule=audit.suggested_rule,
        )

        if notified:
            self.storage.update_candidate_status(candidate_id, "NOTIFIED", classification=audit.classification, summary=summary)
            if audit.classification != "DGA_MALWARE" and audit.risk_score < 0.75:
                # Telemetry / low-medium bursts are shown once (30-day global domain cooldown, 7-day apex burst cooldown)
                self.storage.set_cooldown(domain, "GLOBAL", duration_seconds=30 * 86400, reason=audit.classification or "TELEMETRY_NOTIFIED")
                if is_burst and not is_dga:
                    self.storage.set_cooldown(burst_cooldown_key, "GLOBAL", duration_seconds=7 * 86400, reason="TELEMETRY_BURST_NOTIFIED")
            else:
                self.storage.set_cooldown(domain, client_ip, duration_seconds=12 * 3600, reason="HIGH_RISK_NOTIFIED")
