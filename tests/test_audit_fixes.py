"""Regression tests for the issues found in the December 2026 code audit."""

import asyncio
import datetime
import json
import sqlite3
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp.test_utils import AioHTTPTestCase

from src.access_monitor import AccessLogAgent, parse_log_timestamp
from src.adguard_rules import (
    SENTINEL_MARKER,
    AdGuardRuleManager,
    add_rule,
    is_valid_client_ip,
    is_valid_hostname,
    migrate_legacy_rules,
    quarantine_rule,
    remove_rule,
)
from src.audit import SecurityAuditWorker, read_default_gateway
from src.config import Settings
from src.dashboard import SentinelDashboard, is_allowed_dashboard_host
from src.device_resolver import DeviceResolver
from src.dispatcher import Dispatcher
from src.ingestion import IngestionWorker, parse_querylog_time
from src.main import supervise
from src.storage import StorageEngine


class _Ctx:
    def __init__(self, resp):
        self.resp = resp

    async def __aenter__(self):
        return self.resp

    async def __aexit__(self, *exc):
        return False


def _mock_adguard_session(user_rules):
    """Session mock serving filtering/status and capturing set_rules payloads."""
    session = MagicMock()
    get_resp = MagicMock(status=200)
    get_resp.json = AsyncMock(return_value={"user_rules": list(user_rules)})
    session.get.return_value = _Ctx(get_resp)
    post_resp = MagicMock(status=200)
    post_resp.text = AsyncMock(return_value="")
    session.post.return_value = _Ctx(post_resp)
    return session


# ---------------------------------------------------------------------------
# AdGuard rule syntax (inline "# sentinel" comments made every block ineffective)
# ---------------------------------------------------------------------------

def test_add_rule_uses_separate_marker_line_not_inline_comment():
    rules, changed = add_rule(["||existing.com^"], "||evil.com^$client=192.168.1.5")
    assert changed
    assert rules == ["||existing.com^", SENTINEL_MARKER, "||evil.com^$client=192.168.1.5"]
    assert not any("#" in r for r in rules)


def test_add_rule_is_idempotent_with_legacy_forms():
    _, changed = add_rule(["||evil.com^ # sentinel"], "||evil.com^")
    assert not changed
    _, changed = add_rule(["||*$client=192.168.1.9 # sentinel"], quarantine_rule("192.168.1.9"))
    assert not changed


def test_migrate_legacy_inline_tagged_rules():
    legacy = [
        "! user comment",
        "||eic.tv.wiselg.com^ # sentinel",
        "||mine.example^",
        "||*$client=192.168.1.40 # ai-hunter",
    ]
    migrated, count = migrate_legacy_rules(legacy)
    assert count == 2
    assert migrated == [
        "! user comment",
        SENTINEL_MARKER,
        "||eic.tv.wiselg.com^",
        "||mine.example^",
        SENTINEL_MARKER,
        "||*^$client=192.168.1.40",
    ]
    # Idempotent
    assert migrate_legacy_rules(migrated) == (migrated, 0)


def test_remove_rule_drops_marker_and_legacy_variants():
    rules = ["||keep.com^", SENTINEL_MARKER, "||*^$client=192.168.1.40", "||*$client=192.168.1.40 # sentinel"]
    out, changed = remove_rule(rules, quarantine_rule("192.168.1.40"))
    assert changed
    assert out == ["||keep.com^"]


def test_hostname_and_ip_validation():
    assert is_valid_hostname("eic.tv.wiselg.com")
    assert is_valid_hostname("_dmarc.example.com")
    assert not is_valid_hostname("com")
    assert not is_valid_hostname("evil.com^$dnsrewrite=1.2.3.4")
    assert not is_valid_hostname("a b.com")
    assert not is_valid_hostname("x" * 64 + ".com")
    assert is_valid_client_ip("192.168.1.5")
    assert is_valid_client_ip("fe80::1")
    assert not is_valid_client_ip("192.168.1.5,0.0.0.0")


@pytest.mark.asyncio
async def test_rule_manager_round_trip_posts_plain_rules():
    session = _mock_adguard_session(["||a.com^"])
    mgr = AdGuardRuleManager(Settings(), session_factory=AsyncMock(return_value=session))
    assert await mgr.inject("||b.com^")
    posted = session.post.call_args.kwargs["json"]["rules"]
    assert posted == ["||a.com^", SENTINEL_MARKER, "||b.com^"]


# ---------------------------------------------------------------------------
# Mobile action validation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "action",
    [
        "BLOCCA_GLOBALE::com",                       # whole TLD
        "BLOCCA_GLOBALE::co.uk",                     # public suffix
        "BLOCCA_GLOBALE::evil.com^$important",       # rule injection
        "BLOCCA_DEVICE::evil.com::not-an-ip",
        "QUARANTENA_DEVICE::192.168.1.5$dnsrewrite",
        "UNKNOWN_VERB::evil.com",
    ],
)
async def test_mobile_actions_reject_malformed_targets(temp_storage, action):
    dispatcher = Dispatcher(Settings(), temp_storage)
    dispatcher.inject_adguard_rule = AsyncMock(return_value=True)
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    await dispatcher._handle_notification_action(action)
    dispatcher.inject_adguard_rule.assert_not_awaited()
    assert temp_storage.get_decision_counts() == {}


@pytest.mark.asyncio
async def test_ignora_also_silences_bare_apex(temp_storage):
    dispatcher = Dispatcher(Settings(), temp_storage)
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    await dispatcher._handle_notification_action("IGNORA::cdn.tracker-example.com::192.168.1.10")
    assert temp_storage.match_decision("tracker-example.com", "192.168.1.10")["action"] == "ALLOW"
    assert temp_storage.match_decision("x.tracker-example.com", "192.168.1.10")["action"] == "ALLOW"


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

def test_spoofed_hostname_with_different_mac_does_not_inherit_device(temp_storage):
    temp_storage.upsert_device(ip="192.168.1.20", mac="AA:AA:AA:AA:AA:01", hostname="Umberto-iPhone")
    is_new, rec = temp_storage.upsert_device(
        ip="192.168.1.99", mac="BB:BB:BB:BB:BB:02", hostname="Umberto-iPhone", default_status="PENDING"
    )
    assert is_new is True
    assert rec["approval_status"] == "PENDING"
    assert temp_storage.get_device("192.168.1.20") is not None


def test_dhcp_move_with_unknown_mac_still_merges(temp_storage):
    temp_storage.upsert_device(ip="192.168.1.20", mac="", hostname="Kitchen-Hub")
    is_new, _ = temp_storage.upsert_device(ip="192.168.1.21", mac="", hostname="Kitchen-Hub")
    assert is_new is False
    assert temp_storage.get_device("192.168.1.20") is None


def test_dedupe_keeps_same_name_devices_with_distinct_macs(temp_storage):
    with temp_storage._get_connection() as conn:
        for ip, mac in (("192.168.1.30", "AA:00:00:00:00:01"), ("192.168.1.31", "AA:00:00:00:00:02")):
            conn.execute(
                "INSERT INTO network_devices (ip, mac, hostname, approval_status) VALUES (?, ?, 'iPhone', 'APPROVED')",
                (ip, mac),
            )
    assert temp_storage.deduplicate_devices() == 0
    assert len(temp_storage.get_devices()) == 2


def test_connections_are_closed(temp_storage):
    with temp_storage._get_connection() as conn:
        pass
    with pytest.raises(sqlite3.ProgrammingError):  # "Cannot operate on a closed database"
        conn.execute("SELECT 1")


def test_prune_history_respects_retention(temp_storage):
    temp_storage.record_candidate("old.example.com", "192.168.1.5", 4.0)
    temp_storage.record_candidate("new.example.com", "192.168.1.5", 4.0)
    with temp_storage._get_connection() as conn:
        conn.execute("UPDATE candidates_log SET created_at = '2020-01-01 00:00:00' WHERE domain = 'old.example.com'")
    removed = temp_storage.prune_history(retention_days=30)
    assert removed == {"candidates_log": 1}
    assert [c["domain"] for c in temp_storage.get_recent_candidates()] == ["new.example.com"]


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------

def test_querylog_time_parsing_handles_dst_and_nanoseconds():
    # 02:30+01:00 (after DST ends) is LATER than 02:59+02:00 although it sorts lower as a string
    before = parse_querylog_time("2026-10-25T02:59:00.123456789+02:00")
    after = parse_querylog_time("2026-10-25T02:30:00.000000001+01:00")
    assert after > before
    assert "2026-10-25T02:30:00+01:00" < "2026-10-25T02:59:00+02:00"  # the old string comparison was wrong
    assert parse_querylog_time("garbage") is None
    assert parse_querylog_time("2026-12-10T02:15:37Z").tzinfo is not None


def _make_worker(tmp_path):
    settings = Settings()
    storage = StorageEngine(str(tmp_path / "w.db"))
    dispatcher = MagicMock()
    dispatcher.inject_adguard_rule = AsyncMock(return_value=True)
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    heuristics = MagicMock()
    heuristics.record_query_and_check_burst.return_value = (False, 1)
    heuristics.evaluate_entropy.return_value = (False, 1.0, "")
    worker = IngestionWorker(settings, storage, heuristics, MagicMock(), dispatcher, ip_intel=MagicMock(total_entries=0))
    return worker, storage, dispatcher


def _entry(name, t, client="10.8.0.2"):
    # 10.8.0.0/24 is a WireGuard peer range: is_lan but we bypass resolution via loopback below
    return {"question": {"name": name}, "client": client, "time": t, "reason": "NotFilteredNotFound"}


@pytest.mark.asyncio
async def test_checkpoint_survives_timezone_mix(tmp_path):
    worker, storage, _ = _make_worker(tmp_path)
    storage.set_checkpoint("last_query_time", "2026-12-10T02:00:00+00:00")  # written in UTC
    entries = [
        _entry("a.example.com", "2026-12-10T02:30:00+01:00", client="127.0.0.1"),  # 01:30 UTC: already seen
        _entry("b.example.com", "2026-12-10T03:30:00+01:00", client="127.0.0.1"),  # 02:30 UTC: new
    ]
    with patch("src.ingestion.evaluate_device_shield", return_value=None):
        await worker._process_entries(entries)
    assert storage.get_checkpoint("last_query_time") == "2026-12-10T03:30:00+01:00"
    names = [c.args[0] for c in worker.heuristics.evaluate_entropy.call_args_list]
    assert names == ["b.example.com"]


@pytest.mark.asyncio
async def test_malformed_query_names_are_never_turned_into_rules(tmp_path):
    from src.crypto_shield import activate_sterile_chamber, deactivate_sterile_chamber

    worker, _, dispatcher = _make_worker(tmp_path)
    activate_sterile_chamber("127.0.0.1", duration_minutes=5)
    try:
        await worker._process_entries([_entry("evil.com^$dnsrewrite=1.2.3.4", "2026-12-10T03:00:00Z", client="127.0.0.1")])
    finally:
        deactivate_sterile_chamber("127.0.0.1")
    dispatcher.inject_adguard_rule.assert_not_awaited()


@pytest.mark.asyncio
async def test_shield_alerts_are_throttled_persistently(tmp_path):
    from src.device_shield import DeviceShieldMatch

    worker, _, dispatcher = _make_worker(tmp_path)
    match = MagicMock(spec=DeviceShieldMatch, shield_type="SMART_TV_TELEMETRY", description="ACR")
    with patch("src.ingestion.evaluate_device_shield", return_value=match), \
         patch("src.ingestion.evaluate_dynamic_pricing_tracker", return_value=None), \
         patch("src.ingestion.evaluate_crypto_financial_threat", return_value=None):
        await worker._process_entries([_entry("acr.tv-example.com", "2026-12-10T03:00:00Z", client="127.0.0.1")])
        worker._notified_cache.clear()  # e.g. after a restart: in-memory debounce is gone
        await worker._process_entries([_entry("acr.tv-example.com", "2026-12-10T03:20:00Z", client="127.0.0.1")])
    assert dispatcher.send_mobile_alert.await_count == 1


@pytest.mark.asyncio
async def test_querylog_pagination_follows_older_pages(tmp_path):
    worker, storage, _ = _make_worker(tmp_path)
    storage.set_checkpoint("last_query_time", "2026-12-10T01:00:00Z")
    page1 = {
        "data": [_entry("n1.example.com", "2026-12-10T04:00:02+01:00"), _entry("n2.example.com", "2026-12-10T04:00:01+01:00")],
        "oldest": "2026-12-10T04:00:01+01:00",
    }
    page2 = {"data": [_entry("o1.example.com", "2026-12-10T02:00:00Z")]}
    responses = iter([page1, page2])

    def _get(url, **kw):
        resp = MagicMock(status=200)
        resp.json = AsyncMock(return_value=next(responses))
        _get.urls.append(url)
        return _Ctx(resp)

    _get.urls = []
    session = MagicMock()
    session.get.side_effect = _get
    entries = await worker._fetch_new_querylog_entries(session, None, "http://adguard", batch_limit=2)
    assert len(entries) == 3
    assert "older_than=2026-12-10T04:00:01%2B01:00" in _get.urls[1]


# ---------------------------------------------------------------------------
# Access monitor
# ---------------------------------------------------------------------------

def test_parse_log_timestamp_formats():
    iso = parse_log_timestamp("2026-12-06T00:05:01.615708+00:00 host sshd[1]: x")
    assert iso == datetime.datetime(2026, 12, 6, 0, 5, 1, 615708, tzinfo=datetime.timezone.utc).timestamp()
    assert parse_log_timestamp("2026-12-02 21:00:10,123 fail2ban.actions [159]: NOTICE") is not None
    assert parse_log_timestamp("Dec  2 21:00:01 host sshd[1]: x", now=time.time()) is not None
    assert parse_log_timestamp("no timestamp here") is None


@pytest.mark.asyncio
async def test_sparse_backlog_is_not_a_brute_force(tmp_path, temp_storage):
    auth_log = tmp_path / "auth.log"
    settings = Settings()
    settings.access_monitor.auth_log_path = str(auth_log)
    for attr in ("fail2ban_log_path", "ufw_log_path", "ha_log_path", "caddy_log_path"):
        setattr(settings.access_monitor, attr, str(tmp_path / f"missing_{attr}"))
    dispatcher = MagicMock()
    dispatcher.send_security_alert = AsyncMock(return_value=True)
    agent = AccessLogAgent(settings, temp_storage, dispatcher)
    auth_log.write_text("", encoding="utf-8")
    await agent.scan_once()

    # 6 failures spread over 6 hours, read in a single pass (e.g. after downtime)
    lines = [
        f"2026-12-09T{h:02d}:00:00+00:00 host sshd[{h}]: Failed password for root from 185.220.101.5 port 5{h} ssh2"
        for h in range(6)
    ]
    auth_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert await agent.scan_once() == 0
    dispatcher.send_security_alert.assert_not_awaited()


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------

def test_read_default_gateway(tmp_path):
    route = tmp_path / "route"
    route.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n"
        "enp1s0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\n"
        "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n",
        encoding="utf-8",
    )
    assert read_default_gateway(str(route)) == "192.168.1.254"
    assert read_default_gateway(str(tmp_path / "missing")) == ""


@pytest.mark.asyncio
async def test_arp_spoofing_alone_triggers_audit_alert(temp_storage):
    settings = Settings()
    engine = MagicMock()
    engine.run_audit = AsyncMock(return_value={
        "health_score": 75,
        "status_badge": "GOOD",
        "vulnerabilities_audit": {"exposures": []},
        "threats_audit": {"threats_found": 0},
        "dns_audit": {"dns_healthy": True, "filtering_enabled": True},
        "l2_arp": {"spoof_alerts": ["Cambio MAC rilevato sul gateway"]},
        "recommendations": ["🚨 Layer-2 ARP"],
    })
    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=None)
    dispatcher.send_security_alert = AsyncMock(return_value=True)
    worker = SecurityAuditWorker(settings, temp_storage, engine, dispatcher)
    await worker.run_once()
    dispatcher.send_security_alert.assert_awaited_once()


# ---------------------------------------------------------------------------
# Task supervision
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_supervise_restarts_crashed_worker_and_stops_cleanly():
    stop = asyncio.Event()
    calls = []

    async def worker():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        stop.set()

    with patch("src.main.asyncio.sleep", new=AsyncMock()):
        await asyncio.wait_for(supervise("t", worker, stop), timeout=2)
    assert len(calls) == 2


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

def test_dashboard_host_allowlist():
    assert is_allowed_dashboard_host("192.168.1.198:8087")
    assert is_allowed_dashboard_host("[::1]:8087")
    assert is_allowed_dashboard_host("localhost:8087")
    assert is_allowed_dashboard_host("sentinel.home.arpa")
    assert not is_allowed_dashboard_host("attacker.example:8087")
    assert is_allowed_dashboard_host("attacker.example", ["attacker.example"])
    assert not is_allowed_dashboard_host("")


class TestDashboardHardening(AioHTTPTestCase):
    async def get_application(self):
        settings = Settings()
        import tempfile

        self._tmp = tempfile.NamedTemporaryFile(suffix=".db")
        self.storage = StorageEngine(self._tmp.name)
        self.rules = MagicMock()
        self.rules.inject = AsyncMock(return_value=True)
        self.rules.remove = AsyncMock(return_value=True)
        self.dashboard = SentinelDashboard(settings, self.storage, DeviceResolver(settings), adguard_rules=self.rules)
        return self.dashboard.app

    async def test_dns_rebinding_host_is_rejected(self):
        resp = await self.client.post(
            "/api/devices/block", json={"ip": "192.168.1.50"}, headers={"Host": "rebind.attacker.example"}
        )
        assert resp.status == 421
        self.rules.inject.assert_not_awaited()

    async def test_approve_lifts_quarantine_rule(self):
        resp = await self.client.post("/api/devices/approve", json={"ip": "192.168.1.50"})
        assert resp.status == 200
        self.rules.remove.assert_awaited_once_with("||*^$client=192.168.1.50")

    async def test_block_validates_ip(self):
        for bad in ("192.168.1.50$important", "127.0.0.1"):
            resp = await self.client.post("/api/devices/block", json={"ip": bad})
            assert resp.status == 400
        self.rules.inject.assert_not_awaited()
        resp = await self.client.post("/api/devices/block", json={"ip": "192.168.1.50"})
        assert resp.status == 200
        self.rules.inject.assert_awaited_once_with("||*^$client=192.168.1.50")

    async def test_unbreak_refuses_public_suffix(self):
        resp = await self.client.post("/api/unbreak", json={"domain": "co.uk"})
        assert resp.status == 400
        self.rules.inject.assert_not_awaited()

    async def test_sterile_deactivate_lifts_injected_rules(self):
        from src.crypto_shield import sterile_chamber_manager

        ip = "192.168.1.77"
        resp = await self.client.post("/api/sterile-room/activate", json={"ip": ip, "duration": "abc"})
        assert resp.status == 400
        resp = await self.client.post("/api/sterile-room/activate", json={"ip": ip, "duration": 10})
        assert resp.status == 200
        sterile_chamber_manager.record_injected_rule(ip, f"||criteo.com^$client={ip}")
        resp = await self.client.post("/api/sterile-room/deactivate", json={"ip": ip})
        assert resp.status == 200
        self.rules.remove.assert_awaited_once_with(f"||criteo.com^$client={ip}")

    async def test_stats_are_cached_between_polls(self):
        self.dashboard._fetch_adguard_stats_uncached = AsyncMock(
            return_value={"num_dns_queries": 1, "num_blocked_filtering": 0, "top_blocked_domains": []}
        )
        await self.client.get("/api/stats")
        await self.client.get("/api/blocked_queries")
        assert self.dashboard._fetch_adguard_stats_uncached.await_count == 1


def test_config_tolerates_empty_yaml_sections(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("adguard:\ngemini:\ndashboard:\n  allowed_hosts: [sentinel.example]\n", encoding="utf-8")
    s = Settings.load(str(cfg))
    assert s.adguard.port == 8080
    assert s.dashboard.allowed_hosts == ["sentinel.example"]
    assert json.loads(s.model_dump_json())["storage"]["retention_days"] == 90
