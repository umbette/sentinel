import asyncio
import json
import logging
import signal
import sys

sys.stdout.reconfigure(line_buffering=True)
from src.config import Settings
from src.storage import StorageEngine
from src.heuristics import HeuristicsEngine
from src.gemini_client import GeminiClassifier
from src.dispatcher import Dispatcher
from src.ingestion import IngestionWorker
from src.baseline import DeviceBaseline
from src.guarded_allow import GuardedAllowMonitor, load_rules
from src.alert_exemptions import load_exemptions
from src.breach_watch import BreachWatch, load_services
from src.report import WeeklyDigestWorker
from src.device_resolver import DeviceResolver
from src.dashboard import SentinelDashboard
from src.audit import NetworkAuditEngine, SecurityAuditWorker
from src.access_monitor import AccessLogAgent
from src.device_shield import load_shield_states

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
    force=True
)
logger = logging.getLogger("sentinel.main")

RESTART_BACKOFF_MAX_SEC = 300


async def supervise(name: str, factory, stop_event: asyncio.Event) -> None:
    """
    Runs a long-lived worker coroutine and restarts it with exponential backoff if it ever
    escapes with an exception. Without this a crashed task would die silently while the
    daemon keeps reporting itself as healthy.
    """
    backoff = 5
    while not stop_event.is_set():
        try:
            await factory()
            if stop_event.is_set():
                return  # normal shutdown: workers swallow CancelledError and return
            logger.warning(f"Background task {name} returned unexpectedly; restarting in {backoff}s.")
        except asyncio.CancelledError:
            raise
        except Exception:
            if stop_event.is_set():
                return
            logger.exception(f"Background task {name} crashed; restarting in {backoff}s.")
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, RESTART_BACKOFF_MAX_SEC)


async def main():
    logger.info("Starting Sentinel Core Daemon...")
    settings = Settings.load()

    storage = StorageEngine(settings.storage.db_path)
    saved_shields_raw = storage.get_checkpoint("shield_states_json")
    if saved_shields_raw:
        try:
            load_shield_states(json.loads(saved_shields_raw))
            logger.info("Restored persisted shield states from SQLite storage.")
        except Exception as exc:
            logger.warning(f"Failed restoring shield states: {exc}")
    deduped = storage.deduplicate_devices()
    if deduped:
        logger.info(f"Deduplicated {deduped} stale DHCP device entries from inventory.")
    heuristics = HeuristicsEngine(
        entropy_threshold=settings.heuristics.entropy_threshold,
        rate_burst_threshold=settings.heuristics.rate_burst_threshold,
        rate_window_sec=settings.heuristics.rate_window_sec,
        trusted_domains=set(settings.heuristics.trusted_domains),
    )
    gemini = GeminiClassifier(
        api_key=settings.gemini.api_key,
        model=settings.gemini.model,
        timeout_sec=settings.gemini.timeout_sec,
        thinking_budget=settings.gemini.thinking_budget,
        max_calls_per_minute=settings.gemini.max_calls_per_minute,
        max_calls_per_day=settings.gemini.max_calls_per_day,
        circuit_breaker_sec=settings.gemini.circuit_breaker_sec,
    )
    resolver = DeviceResolver(settings, storage=storage)
    dispatcher = Dispatcher(settings, storage, device_resolver=resolver)
    baseline = DeviceBaseline(
        storage,
        enabled=settings.baseline.enabled,
        learning_days=settings.baseline.learning_days,
        max_profile_size=settings.baseline.max_profile_size,
        max_alerts_per_day=settings.baseline.max_alerts_per_day,
    )
    guarded_rules = load_rules(settings.guarded_allow.rules_file) if settings.guarded_allow.enabled else []
    if guarded_rules:
        logger.info(f"Guarded allowlist: watching {sum(len(r.domains) for r in guarded_rules)} domains in {len(guarded_rules)} rule(s).")
    exemptions = (
        load_exemptions(settings.alert_exemptions.exemptions_file) if settings.alert_exemptions.enabled else []
    )
    if exemptions:
        logger.info(f"Alert exemptions: {len(exemptions)} loaded.")
    breach_watch = BreachWatch(
        load_services(settings.breach_watch.services_file) if settings.breach_watch.enabled else []
    )
    if breach_watch.services:
        active = breach_watch.active()
        logger.info(f"Breach watch: {len(active)} of {len(breach_watch.services)} service(s) in their watch window.")
    ingestion = IngestionWorker(
        settings, storage, heuristics, gemini, dispatcher, baseline=baseline,
        guarded=GuardedAllowMonitor(guarded_rules),
        exemptions=exemptions,
        breach_watch=breach_watch,
    )
    audit_engine = NetworkAuditEngine(
        settings, storage, resolver, heuristics=heuristics, adguard_rules=dispatcher.adguard_rules
    )
    audit_worker = SecurityAuditWorker(settings, storage, audit_engine, dispatcher) if settings.audit.enabled else None
    access_agent = AccessLogAgent(settings, storage, dispatcher) if settings.access_monitor.enabled else None
    digest_worker = WeeklyDigestWorker(settings, storage, dispatcher, baseline=baseline)

    dashboard = SentinelDashboard(
        settings,
        storage,
        resolver,
        audit_engine=audit_engine,
        audit_worker=audit_worker,
        access_agent=access_agent,
        gemini=gemini,
        adguard_rules=dispatcher.adguard_rules,
        baseline=baseline,
        digest_worker=digest_worker,
    ) if settings.dashboard.enabled else None
    if dashboard:
        await dashboard.start()

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def _signal_handler():
        logger.info("Shutdown signal received, initiating graceful stop...")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, _signal_handler)

    # Every rule Sentinel writes is re-checked against AdGuard once filters have reloaded
    dispatcher.adguard_rules.verify_after_inject = True

    # Repair rules written by older versions with an inline "# sentinel" comment (ignored by AdGuard)
    try:
        await dispatcher.adguard_rules.migrate_legacy()
    except Exception as exc:
        logger.warning(f"Could not check AdGuard rules for legacy Sentinel tags: {exc}")

    workers = [("IngestionTask", ingestion.run), ("WebSocketTask", dispatcher.listen_ha_websocket)]
    if audit_worker:
        workers.append(("SecurityAuditTask", audit_worker.run))
    if access_agent:
        workers.append(("AccessLogAgentTask", access_agent.run))
    if settings.report.weekly_digest:
        workers.append(("WeeklyDigestTask", digest_worker.run))
    tasks = [asyncio.create_task(supervise(name, factory, stop_event), name=name) for name, factory in workers]

    logger.info("Sentinel Core initialized and active.")
    await stop_event.wait()

    logger.info("Stopping background tasks...")
    for task in tasks:
        task.cancel()

    await asyncio.gather(*tasks, return_exceptions=True)
    if dashboard:
        await dashboard.stop()
    await dispatcher.close()
    logger.info("Sentinel Core cleanly halted.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        pass
