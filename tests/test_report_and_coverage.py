import datetime
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.audit import NetworkAuditEngine
from src.baseline import DeviceBaseline
from src.config import Settings
from src.device_resolver import DeviceInfo
from src.doctor import FAIL, OK, WARN, check_adguard, check_home_assistant, check_static
from src.gemini_client import DomainClassification
from src.heuristics import HeuristicsEngine
from src.ingestion import IngestionWorker
from src.ip_intel import ThreatIPIndex
from src.report import DIGEST_CHECKPOINT, WeeklyDigestWorker, build_report, render_digest


class _Resp:
    def __init__(self, payload, status=200):
        self.status = status
        self._payload = payload

    async def json(self, content_type=None):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _session(route):
    session = MagicMock()

    def _get(url, **kwargs):
        status, payload = route(url)
        return _Resp(payload, status)

    session.get = MagicMock(side_effect=_get)
    return session


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --------------------------------------------------------------------------- traffic counters
@pytest.mark.asyncio
async def test_ingestion_counts_per_device_traffic_and_blocked_apex(temp_storage):
    settings = Settings()
    gemini = MagicMock()
    gemini.classify_domain = AsyncMock(return_value=DomainClassification(
        classification="BENIGN", risk_score=0.1, summary="", suggested_rule=""))
    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    dispatcher.device_resolver.resolve = AsyncMock(return_value=DeviceInfo(
        ip="192.168.1.10", name="TV", icon="📺", device_type="SMART_TV",
        display_name="📺 TV (192.168.1.10)", is_known_static=True))
    worker = IngestionWorker(settings, temp_storage, HeuristicsEngine(), gemini, dispatcher,
                             ip_intel=ThreatIPIndex(auto_load=False))
    base = _now() - datetime.timedelta(minutes=5)
    temp_storage.set_checkpoint("last_query_time", _iso(base - datetime.timedelta(seconds=1)))
    entries = [
        {"time": _iso(base), "reason": "FilteredBlackList", "client": "192.168.1.10", "question": {"name": "ads.lgsmartad.com"}},
        {"time": _iso(base + datetime.timedelta(seconds=1)), "reason": "FilteredBlackList", "client": "192.168.1.10", "question": {"name": "x.lgsmartad.com"}},
        {"time": _iso(base + datetime.timedelta(seconds=2)), "reason": "NotFilteredNotFound", "client": "192.168.1.10", "question": {"name": "www.lge.com"}},
        {"time": _iso(base + datetime.timedelta(seconds=3)), "reason": "FilteredBlackList", "client": "172.22.0.2", "question": {"name": "ads.example.com"}},
    ]
    await worker._process_entries(entries)
    since = (base - datetime.timedelta(days=1)).strftime("%Y-%m-%d")
    traffic = temp_storage.get_traffic_since(since)
    assert traffic == [{"client_ip": "192.168.1.10", "total": 3, "blocked": 2}]  # Docker client excluded
    assert temp_storage.get_top_blocked_since(since, "192.168.1.10") == [{"apex": "lgsmartad.com", "count": 2}]

    # The same batch fetched again (overlapping poll) is not counted twice
    await worker._process_entries(entries)
    assert temp_storage.get_traffic_since(since)[0]["total"] == 3


# --------------------------------------------------------------------------- report + digest
def _seed_report_data(storage):
    day = _now().strftime("%Y-%m-%d")
    storage.upsert_device(ip="192.168.1.10", mac="AA:00:00:00:00:10", hostname="TV Salotto", icon="📺")
    storage.add_traffic({(day, "192.168.1.10"): (1000, 400), (day, "192.168.1.20"): (50, 0)},
                        {(day, "192.168.1.10", "lgsmartad.com"): 300, (day, "192.168.1.10", "lgappstv.com"): 100})
    storage.record_baseline_event(_now().timestamp(), "AA:00:00:00:00:10", "192.168.1.10",
                                  "drop.exfil-box.net", "exfil-box.net", "NEW_DESTINATION")
    storage.save_audit_report(
        health_score=80, devices_scanned=2, open_ports=0, threats_found=0, dns_healthy=True,
        report={"dns_coverage": {"invisible": [{"ip": "192.168.1.30", "mac": "", "name": "Tablet"}]},
                "rules_audit": {"ineffective": ["||x.com^"]}},
    )


def test_build_and_render_weekly_report(temp_storage):
    _seed_report_data(temp_storage)
    bl = DeviceBaseline(temp_storage)
    bl.observe("AA:00:00:00:00:10", "lge.com")
    report = build_report(temp_storage, bl, days=7)

    assert report["totals"]["queries"] == 1050 and report["totals"]["blocked"] == 400
    tv = report["devices"][0]
    assert tv["name"] == "TV Salotto" and tv["blocked_pct"] == 40.0 and tv["baseline"] == "LEARNING"
    assert tv["top_blocked"][0] == {"apex": "lgsmartad.com", "count": 300}
    assert report["new_destinations"][0]["device"] == "TV Salotto"
    assert report["invisible_devices"][0]["name"] == "Tablet"
    assert report["ineffective_rules"] == ["||x.com^"]

    digest = render_digest(report)
    assert "1.050 query" in digest["message"] and "1 dispositivi fuori da AdGuard" in digest["message"]
    md = digest["markdown"]
    assert "TV Salotto" in md and "lgsmartad.com (300)" in md
    assert "drop.exfil-box.net" in md and "Tablet (192.168.1.30)" in md and "||x.com^" in md


@pytest.mark.asyncio
async def test_weekly_digest_fires_once_on_configured_local_day(temp_storage):
    settings = Settings()
    settings.report.weekday, settings.report.hour, settings.report.timezone = 6, 18, "Europe/Rome"
    dispatcher = MagicMock()
    dispatcher.send_security_alert = AsyncMock(return_value=True)
    worker = WeeklyDigestWorker(settings, temp_storage, dispatcher)

    # Sunday 2026-12-13 17:30 UTC = 18:30 in Rome (CET)
    sunday_evening = datetime.datetime(2026, 12, 13, 17, 30, tzinfo=datetime.timezone.utc)
    saturday = sunday_evening - datetime.timedelta(days=1)
    sunday_morning = datetime.datetime(2026, 12, 13, 8, 0, tzinfo=datetime.timezone.utc)
    assert not worker.is_due(saturday) and not worker.is_due(sunday_morning)
    assert await worker.run_once(sunday_evening) is True
    assert temp_storage.get_checkpoint(DIGEST_CHECKPOINT) == "2026-12-13"
    assert await worker.run_once(sunday_evening + datetime.timedelta(hours=2)) is False
    assert dispatcher.send_security_alert.await_count == 1
    assert dispatcher.send_security_alert.await_args.kwargs["notification_id"] == "sentinel_weekly_digest"

    # A failed push is retried at the next check
    dispatcher.send_security_alert = AsyncMock(return_value=False)
    next_sunday = sunday_evening + datetime.timedelta(days=7)
    assert await worker.run_once(next_sunday) is False
    assert temp_storage.get_checkpoint(DIGEST_CHECKPOINT) == "2026-12-13"


# --------------------------------------------------------------------------- DNS coverage
@pytest.mark.asyncio
async def test_dns_coverage_finds_online_hosts_that_never_use_adguard(temp_storage):
    temp_storage.upsert_device(ip="192.168.1.137", mac="02:00:00:00:01:37", hostname="Tablet")
    day = _now().strftime("%Y-%m-%d")
    temp_storage.add_traffic({(day, "192.168.1.50"): (10, 0)}, {})  # already seen by Sentinel: no API call

    def route(url):
        if "search=192.168.1.13" in url and "search=192.168.1.137" not in url:
            raise AssertionError("unexpected")
        if "search=192.168.1.137" in url:
            # substring hits from other clients only
            return 200, {"data": [{"client": "192.168.1.13"}], "oldest": ""}
        if "search=192.168.1.181" in url:
            # first scan window has no match but a cursor: the match is further back
            if "older_than=" not in url:
                return 200, {"data": [], "oldest": "2026-11-30T10:00:00Z"}
            return 200, {"data": [{"client": "192.168.1.181"}], "oldest": "2026-11-20T10:00:00Z"}
        return 500, {}

    engine = NetworkAuditEngine(Settings(), temp_storage, MagicMock())
    arp = [
        {"ip": "192.168.1.1", "mac": "02:00:00:00:00:01"},   # gateway: skipped
        {"ip": "192.168.1.50", "mac": "AA:00:00:00:00:50"},  # counted locally
        {"ip": "192.168.1.137", "mac": "02:00:00:00:01:37"},  # never in querylog -> invisible
        {"ip": "192.168.1.181", "mac": "02:00:00:00:01:81"},  # in querylog -> fine
        {"ip": "192.168.1.99", "mac": "00:11:22:33:44:55"},   # API error -> unknown, not reported
    ]
    result = await engine.audit_dns_coverage(_session(route), arp, gateway_ip="192.168.1.1")
    assert result["checked"] == 3
    assert result["invisible"] == [{"ip": "192.168.1.137", "mac": "02:00:00:00:01:37", "name": "Tablet"}]


# --------------------------------------------------------------------------- doctor
@pytest.mark.asyncio
async def test_doctor_flags_anonymized_querylog_and_bad_credentials():
    settings = Settings()

    def good(url):
        if url.endswith("/control/status"):
            return 200, {"version": "v0.107", "protection_enabled": True}
        if url.endswith("/control/querylog/config"):
            return 200, {"enabled": True, "interval": 2 * 86_400_000, "anonymize_client_ip": True}
        if url.endswith("/control/filtering/status"):
            return 200, {"enabled": True, "filters": [{"enabled": True}]}
        return 404, None

    checks = await check_adguard(settings, _session(good))
    levels = {c.level for c in checks}
    assert FAIL in levels and WARN in levels
    assert any("anonimizza" in c.message for c in checks)
    assert any("2 giorni" in c.message for c in checks)

    checks = await check_adguard(settings, _session(lambda url: (401, None)))
    assert checks[0].level == FAIL and "credenziali" in checks[0].message


@pytest.mark.asyncio
async def test_doctor_checks_home_assistant_notify_service():
    settings = Settings()
    assert (await check_home_assistant(settings, _session(lambda u: (200, {}))))[0].level == WARN  # no token
    settings.home_assistant.token = "t"
    settings.home_assistant.notify_service = "mobile_app_phone"

    def ha(url):
        if url.endswith("/api/"):
            return 200, {"message": "API running."}
        return 200, [{"domain": "notify", "services": {"notify": {}}}]

    checks = await check_home_assistant(settings, _session(ha))
    assert checks[0].level == OK
    assert checks[1].level == FAIL and "mobile_app_phone" in checks[1].message


def test_doctor_static_checks(tmp_path):
    settings = Settings()
    checks = check_static(settings, str(tmp_path / "missing.yaml"))
    messages = " ".join(c.message for c in checks)
    assert "GEMINI_API_KEY" in messages and "api_key" in messages
