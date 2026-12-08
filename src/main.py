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
        rate_window_sec=settings.heuristics.rate_window_sec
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
    ingestion = IngestionWorker(settings, storage, heuristics, gemini, dispatcher)
    audit_engine = NetworkAuditEngine(settings, storage, resolver, heuristics=heuristics)
    audit_worker = SecurityAuditWorker(settings, storage, audit_engine, dispatcher) if settings.audit.enabled else None
    access_agent = AccessLogAgent(settings, storage, dispatcher) if settings.access_monitor.enabled else None

    dashboard = SentinelDashboard(
        settings,
        storage,
        resolver,
        audit_engine=audit_engine,
        audit_worker=audit_worker,
        access_agent=access_agent,
        gemini=gemini,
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

    tasks = [
        asyncio.create_task(ingestion.run(), name="IngestionTask"),
        asyncio.create_task(dispatcher.listen_ha_websocket(), name="WebSocketTask"),
    ]
    if audit_worker:
        tasks.append(asyncio.create_task(audit_worker.run(), name="SecurityAuditTask"))
    if access_agent:
        tasks.append(asyncio.create_task(access_agent.run(), name="AccessLogAgentTask"))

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
