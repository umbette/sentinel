import datetime
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.baseline import DYNAMIC, LEARNING, NEW_DESTINATION, PROFILE_DRIFT, STABLE, DeviceBaseline, device_key_for
from src.config import Settings
from src.device_resolver import DeviceInfo
from src.gemini_client import DomainClassification, GeminiClassifier
from src.heuristics import HeuristicsEngine
from src.ingestion import IngestionWorker, is_lan_client
from src.ip_intel import ThreatIPIndex

DAY = 86400.0
T0 = 1_780_000_000.0


def _iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --------------------------------------------------------------------------- DeviceBaseline
def test_stable_device_reports_only_new_destinations(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=7, max_profile_size=40, max_alerts_per_day=3)
    for apex in ("amazon.com", "a2z.com", "amazonaws.com"):
        assert bl.observe("AA:BB", apex, now=T0) is None  # learning: never alerts
    assert bl.summary("AA:BB")["status"] == LEARNING

    # After the learning window, known destinations stay silent...
    assert bl.observe("AA:BB", "amazon.com", now=T0 + 8 * DAY) is None
    assert bl.summary("AA:BB")["status"] == STABLE
    # ...and a first-ever destination is reported with the learned profile as context
    ev = bl.observe("AA:BB", "evil-c2.net", now=T0 + 8 * DAY + 60)
    assert ev is not None and ev.kind == NEW_DESTINATION
    assert ev.apex == "evil-c2.net" and ev.profile_size == 3
    assert "amazon.com" in ev.sample_domains
    # Reported once: the destination is now part of the profile
    assert bl.observe("AA:BB", "evil-c2.net", now=T0 + 8 * DAY + 120) is None


def test_busy_device_becomes_dynamic_and_never_alerts(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=7, max_profile_size=5)
    for i in range(10):
        bl.observe("PC", f"site{i}.com", now=T0 + i)
    assert bl.summary("PC")["status"] == DYNAMIC
    assert bl.observe("PC", "brand-new.com", now=T0 + 30 * DAY) is None


def test_daily_alert_budget_then_single_drift_event(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=1, max_profile_size=40, max_alerts_per_day=2)
    bl.observe("TV", "lge.com", now=T0)
    now = T0 + 2 * DAY
    kinds = [getattr(bl.observe("TV", f"new{i}.com", now=now + i), "kind", None) for i in range(5)]
    assert kinds == [NEW_DESTINATION, NEW_DESTINATION, PROFILE_DRIFT, None, None]
    # Budget resets the next (UTC) day
    ev = bl.observe("TV", "tomorrow.com", now=now + DAY)
    assert ev is not None and ev.kind == NEW_DESTINATION


def test_stable_profile_that_keeps_growing_goes_dynamic(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=1, max_profile_size=3, max_alerts_per_day=100)
    bl.observe("X", "a.com", now=T0)
    for i in range(4):
        bl.observe("X", f"n{i}.com", now=T0 + 2 * DAY + i)
    assert bl.summary("X")["status"] == DYNAMIC
    assert bl.observe("X", "z.com", now=T0 + 3 * DAY) is None


def test_bootstrap_learns_history_without_alerts_and_persists(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=7)
    bl.bootstrapping = True
    bl.learn("CAM", "blink.com", first_seen=T0 - 20 * DAY)
    bl.learn("CAM", "immedia-semi.com", first_seen=T0 - 19 * DAY)
    # Live traffic during the bootstrap must not graduate the profile on partial data
    assert bl.observe("CAM", "amazonaws.com", now=T0) is None
    assert temp_storage.get_baseline_profile("CAM")["status"] == LEARNING
    # ...nor alert on an already-stable profile whose history is still loading
    bl.learn("OLD", "a.com", first_seen=T0 - 30 * DAY)
    temp_storage.save_baseline_profile("OLD", T0 - 30 * DAY, STABLE)
    bl._profiles.pop("OLD")
    assert bl.observe("OLD", "not-yet-loaded.com", now=T0) is None
    bl.finalize(now=T0)
    assert bl.summary("CAM")["status"] == STABLE

    # A new instance (daemon restart) resumes from SQLite
    bl2 = DeviceBaseline(temp_storage, learning_days=7)
    assert bl2.observe("CAM", "blink.com", now=T0 + 60) is None
    ev = bl2.observe("CAM", "unknown-host.ru", now=T0 + 120)
    assert ev is not None and ev.kind == NEW_DESTINATION
    assert bl2.overview()["CAM"]["domains"] == 4


def test_disabled_baseline_is_inert(temp_storage):
    bl = DeviceBaseline(temp_storage, enabled=False)
    assert bl.observe("A", "x.com", now=T0) is None
    assert temp_storage.get_baseline_profile("A") is None


def test_device_key_prefers_mac():
    assert device_key_for("192.168.1.5", {"mac": "aa:bb:cc:dd:ee:ff"}) == "AA:BB:CC:DD:EE:FF"
    assert device_key_for("192.168.1.5", {"mac": ""}) == "192.168.1.5"
    assert device_key_for("192.168.1.5", None) == "192.168.1.5"


def test_lan_client_filter():
    assert is_lan_client("192.168.1.10")
    assert is_lan_client("10.8.0.2")  # WireGuard peers are real clients
    assert not is_lan_client("127.0.0.1")
    assert not is_lan_client("172.22.0.2")  # Docker bridge
    assert not is_lan_client("not-an-ip")


# --------------------------------------------------------------------------- heuristics helpers
def test_public_apex_skips_local_and_reverse_names():
    h = HeuristicsEngine()
    assert h.get_public_apex("a.b.amazon.co.uk") == "amazon.co.uk"
    assert h.get_public_apex("wpad.home") is None
    assert h.get_public_apex("1.1.168.192.in-addr.arpa") is None
    assert h.get_public_apex("_dns.resolver.arpa") is None


def test_trusted_domains_are_benign_with_subdomains():
    h = HeuristicsEngine(trusted_domains={"Corp-Example.com"})
    assert h.is_known_benign("corp-example.com")
    assert not h.is_known_benign("other-example.com")
    # Entropy on a trusted apex is never flagged
    is_dga, _, _ = h.evaluate_entropy("x9f3kq2zv8w1.corp-example.com")
    assert is_dga is False


def test_trusted_domains_env_is_merged(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_TRUSTED_DOMAINS", "corp-example.com, Other.ORG ,")
    cfg = tmp_path / "config.yaml"
    cfg.write_text("heuristics:\n  trusted_domains: [first.net]\n")
    settings = Settings.load(str(cfg))
    assert set(settings.heuristics.trusted_domains) == {"first.net", "corp-example.com", "other.org"}


# --------------------------------------------------------------------------- Gemini fallback
@pytest.mark.asyncio
async def test_gemini_fallback_for_new_destination_is_reviewable():
    clf = GeminiClassifier(api_key="")
    res = await clf.classify_domain(
        domain="cdn.unknown-vendor.io", client_ip="192.168.1.20", entropy=2.1, burst_count=1,
        is_dga=False, trigger=NEW_DESTINATION, baseline_context="Device normally contacts 5 domains",
    )
    assert res.classification == "SUSPICIOUS"
    assert res.risk_score >= 0.40  # must not be silently dismissed
    assert res.suggested_rule == "||cdn.unknown-vendor.io^$client=192.168.1.20"


# --------------------------------------------------------------------------- ingestion integration
def _worker(temp_storage, gemini_result, bl):
    settings = Settings()
    settings.admission.enabled = False
    gemini = MagicMock()
    gemini.classify_domain = AsyncMock(return_value=gemini_result)
    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    dispatcher.send_new_device_alert = AsyncMock(return_value=True)
    dispatcher.inject_adguard_rule = AsyncMock(return_value=True)
    dispatcher.device_resolver = MagicMock()
    dispatcher.device_resolver.resolve = AsyncMock(
        return_value=DeviceInfo(
            ip="192.168.1.50", name="Camera", icon="📷", device_type="CAMERA",
            display_name="📷 Camera (192.168.1.50)", mac="AA:00:00:00:00:01",
        )
    )
    worker = IngestionWorker(
        settings, temp_storage, HeuristicsEngine(rate_burst_threshold=1000), gemini, dispatcher,
        ip_intel=ThreatIPIndex(auto_load=False), baseline=bl,
    )
    return worker, gemini, dispatcher


def _entry(ts: float, name: str, client: str = "192.168.1.50", reason: str = "NotFilteredNotFound"):
    return {"time": _iso(ts), "reason": reason, "client": client, "question": {"name": name}}


@pytest.mark.asyncio
async def test_ingestion_alerts_on_new_destination_of_stable_device(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=7)
    worker, gemini, dispatcher = _worker(
        temp_storage,
        DomainClassification(classification="SUSPICIOUS", risk_score=0.7, summary="Terza parte", suggested_rule=""),
        bl,
    )
    temp_storage.set_checkpoint("last_query_time", _iso(T0 - 1))
    # Learning period: plain, low-entropy traffic produces no triage at all
    await worker._process_entries([_entry(T0, "rest.camera-vendor.com"), _entry(T0 + 5, "time.camera-vendor.com")])
    gemini.classify_domain.assert_not_awaited()

    # After the window: known destination silent, new one triaged with the baseline context
    later = T0 + 8 * DAY
    await worker._process_entries([_entry(later, "api.camera-vendor.com"), _entry(later + 1, "drop.exfil-box.net")])
    assert gemini.classify_domain.await_count == 1
    kwargs = gemini.classify_domain.await_args.kwargs
    assert kwargs["domain"] == "drop.exfil-box.net"
    assert kwargs["trigger"] == NEW_DESTINATION
    assert "camera-vendor.com" in kwargs["baseline_context"]
    dispatcher.send_mobile_alert.assert_awaited_once()
    assert "Prima connessione" in dispatcher.send_mobile_alert.await_args.kwargs["summary"]
    # Profile is keyed by MAC, so a DHCP change keeps the history
    assert temp_storage.get_baseline_profile("AA:00:00:00:00:01") is not None


@pytest.mark.asyncio
async def test_ingestion_never_alerts_baseline_for_known_benign_or_local(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=1)
    worker, gemini, _ = _worker(
        temp_storage,
        DomainClassification(classification="SUSPICIOUS", risk_score=0.7, summary="x", suggested_rule=""),
        bl,
    )
    temp_storage.set_checkpoint("last_query_time", _iso(T0 - 1))
    await worker._process_entries([_entry(T0, "rest.camera-vendor.com")])
    later = T0 + 2 * DAY
    await worker._process_entries([
        _entry(later, "www.google.com"),            # universal platform: learned, not reported
        _entry(later + 1, "printer.home"),          # local name: ignored
        _entry(later + 2, "docker-thing.net", client="172.22.0.2"),  # container traffic: ignored
        _entry(later + 3, "blocked.net", reason="FilteredBlackList"),  # already blocked
    ])
    gemini.classify_domain.assert_not_awaited()


class _Resp:
    def __init__(self, payload):
        self.status = 200
        self._payload = payload

    async def json(self):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


@pytest.mark.asyncio
async def test_bootstrap_seeds_profiles_from_querylog(temp_storage):
    temp_storage.upsert_device(ip="192.168.1.50", mac="AA:00:00:00:00:01", hostname="Camera")
    temp_storage.upsert_device(ip="172.22.0.2", hostname="container")
    bl = DeviceBaseline(temp_storage, learning_days=7)
    worker, _, dispatcher = _worker(temp_storage, None, bl)
    old = T0 - 20 * DAY
    page = {
        "data": [
            _entry(old, "rest.camera-vendor.com"),
            _entry(old + 60, "time.camera-vendor.com"),
            _entry(old + 120, "cdn.camera-vendor.net"),
            _entry(old + 180, "other.net", client="192.168.1.5"),  # substring match of a different client
            _entry(old + 240, "ads.tracker.com", reason="FilteredBlackList"),
        ],
        "oldest": _iso(old),
    }
    # AdGuard scans in windows: an empty page that still carries a cursor is NOT the end
    older_page = {"data": [_entry(old - DAY, "ota.camera-vendor.org")], "oldest": _iso(old - DAY)}
    pages = {"": {"data": [], "oldest": _iso(old + 3600)}, _iso(old + 3600): page, _iso(old): older_page}

    def _get(url, **kwargs):
        cursor = url.split("older_than=")[1].replace("%2B", "+") if "older_than=" in url else ""
        if "search=192.168.1.50" not in url:
            raise AssertionError(url)
        return _Resp(pages.get(cursor, {"data": [], "oldest": cursor}))  # unchanged cursor = end

    session = MagicMock()
    session.get = MagicMock(side_effect=_get)
    dispatcher.get_session = AsyncMock(return_value=session)

    learned = await worker.bootstrap_baseline(auth=None, base_url="http://adguard")
    assert learned == 4
    assert sorted(temp_storage.get_baseline_domains("AA:00:00:00:00:01")) == [
        "camera-vendor.com", "camera-vendor.net", "camera-vendor.org"]
    assert temp_storage.get_baseline_profile("172.22.0.2") is None
    assert bl.summary("AA:00:00:00:00:01")["status"] == STABLE  # 20 days of history ≥ learning window
    assert temp_storage.get_checkpoint("baseline_bootstrapped")
    url = session.get.call_args.args[0]
    assert "search=192.168.1.50" in url


def test_exclude_marks_device_dynamic_once(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=1)
    bl.observe("PHONE", "a.com", now=T0)
    bl.observe("PHONE", "a.com", now=T0 + 2 * DAY)  # graduates STABLE
    assert bl.summary("PHONE")["status"] == STABLE
    assert bl.exclude("PHONE") is True
    assert bl.exclude("PHONE") is False
    assert bl.observe("PHONE", "brand-new.com", now=T0 + 3 * DAY) is None
    assert bl.summary("PHONE")["status"] == DYNAMIC


@pytest.mark.asyncio
async def test_general_purpose_devices_are_never_profiled(temp_storage):
    # A phone that rarely uses AdGuard has a tiny profile and would look "stable": it must be excluded
    temp_storage.upsert_device(ip="192.168.1.60", mac="AA:00:00:00:00:60", hostname="POCO-X7-Pro.home", category="DEVICE")
    bl = DeviceBaseline(temp_storage, learning_days=1)
    for apex in ("xiaomi.com", "google.com"):
        bl.learn("AA:00:00:00:00:60", apex, first_seen=T0 - 10 * DAY)
    bl.finalize(now=T0)
    assert bl.summary("AA:00:00:00:00:60")["status"] == STABLE

    worker, gemini, _ = _worker(
        temp_storage,
        DomainClassification(classification="TELEMETRY", risk_score=0.5, summary="x", suggested_rule=""),
        bl,
    )
    from src.device_resolver import DeviceResolver
    worker.dispatcher.device_resolver.categorize_device = DeviceResolver(Settings()).categorize_device
    worker._exclude_general_purpose_devices()  # startup sweep, hostname-based (stored category is stale)
    assert bl.summary("AA:00:00:00:00:60")["status"] == DYNAMIC
    temp_storage.set_checkpoint("last_query_time", _iso(T0 - 1))
    await worker._process_entries([_entry(T0 + 60, "www.linkedin.com", client="192.168.1.60")])
    gemini.classify_domain.assert_not_awaited()


@pytest.mark.asyncio
async def test_new_phone_is_excluded_on_first_sight(temp_storage):
    bl = DeviceBaseline(temp_storage, learning_days=7)
    worker, _, dispatcher = _worker(temp_storage, None, bl)
    dispatcher.device_resolver.resolve = AsyncMock(return_value=DeviceInfo(
        ip="192.168.1.61", name="Galaxy-S24", icon="📱", device_type="MOBILE",
        display_name="📱 Galaxy-S24 (192.168.1.61)", mac="AA:00:00:00:00:61",
    ))
    temp_storage.set_checkpoint("last_query_time", _iso(T0 - 1))
    await worker._process_entries([_entry(T0, "www.example.com", client="192.168.1.61")])
    assert bl.summary("AA:00:00:00:00:61")["status"] == DYNAMIC
