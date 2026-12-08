"""Tests for device DHCP deduplication, benign/telemetry noise suppression, and DNS hardening audit."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.audit import NetworkAuditEngine
from src.config import Settings
from src.device_resolver import DeviceInfo, DeviceResolver
from src.gemini_client import DomainClassification
from src.heuristics import HeuristicsEngine
from src.ingestion import IngestionWorker
from src.ip_intel import ThreatIPIndex


class _MockAsyncCtx:
    def __init__(self, resp):
        self.resp = resp

    async def __aenter__(self):
        return self.resp

    async def __aexit__(self, exc_type, exc, tb):
        pass


def test_storage_device_deduplicates_dhcp_ip_change(temp_storage):
    # 1. Register approved Smart TV at .210 with MAC
    is_new, dev = temp_storage.upsert_device(
        ip="192.168.1.210",
        mac="c0:d7:aa:b2:49:52",
        hostname="LGwebOSTV.home",
        category="SMART_TV",
        icon="📺",
        default_status="APPROVED",
    )
    assert is_new is True

    # 2. Same device reconnects with new DHCP IP .185 (same MAC)
    is_new2, dev2 = temp_storage.upsert_device(
        ip="192.168.1.185",
        mac="C0:D7:AA:B2:49:52",
        hostname="LGwebOSTV.home",
        category="SMART_TV",
        icon="📺",
        default_status="PENDING",
    )
    assert is_new2 is False
    assert dev2["ip"] == "192.168.1.185"
    assert dev2["approval_status"] == "APPROVED"
    assert temp_storage.get_device("192.168.1.210") is None

    # 3. Phone with MAC randomization keeps same meaningful hostname across DHCP IP change
    temp_storage.upsert_device(
        ip="192.168.1.154",
        mac="",
        hostname="POCO-X6-Pro-5G.home",
        category="MOBILE",
        icon="📱",
        default_status="APPROVED",
    )
    is_new3, dev3 = temp_storage.upsert_device(
        ip="192.168.1.166",
        mac="",
        hostname="POCO-X6-Pro-5G.home",
        category="MOBILE",
        icon="📱",
        default_status="PENDING",
    )
    assert is_new3 is False
    assert dev3["ip"] == "192.168.1.166"
    assert dev3["approval_status"] == "APPROVED"

    # 4. Generic/raw-IP hostnames without MAC must NOT merge into existing devices
    is_new4, _ = temp_storage.upsert_device(
        ip="192.168.1.230",
        mac="",
        hostname="192.168.1.230",
        default_status="PENDING",
    )
    is_new5, _ = temp_storage.upsert_device(
        ip="192.168.1.231",
        mac="",
        hostname="192.168.1.231",
        default_status="PENDING",
    )
    assert is_new4 is True
    assert is_new5 is True


def test_storage_deduplicate_devices_cleanup(temp_storage):
    with temp_storage._get_connection() as conn:
        conn.execute(
            "INSERT INTO network_devices (ip, hostname, approval_status, last_seen) VALUES (?, ?, 'APPROVED', '2026-11-25 10:00:00')",
            ("192.168.1.210", "LGwebOSTV.home"),
        )
        conn.execute(
            "INSERT INTO network_devices (ip, hostname, approval_status, last_seen) VALUES (?, ?, 'APPROVED', '2026-11-25 18:00:00')",
            ("192.168.1.185", "LGwebOSTV.home"),
        )
    removed = temp_storage.deduplicate_devices()
    assert removed == 1
    remaining = temp_storage.get_devices()
    assert len(remaining) == 1
    assert remaining[0]["ip"] == "192.168.1.185"


def test_heuristics_bypasses_enterprise_ad_wpad_and_zscaler():
    h = HeuristicsEngine(rate_burst_threshold=3, rate_window_sec=60)
    infra_domains = [
        "_ldap._tcp.dc._msdcs.home.ms.unilever.com",
        "wpad.eu.unilever.com",
        "pac.zscloud.net",
        "gateway.zscloud.net",
    ]
    for dom in infra_domains:
        is_dga, _, _ = h.evaluate_entropy(dom)
        assert is_dga is False
        for _ in range(10):
            is_burst, _ = h.record_query_and_check_burst("192.168.1.229", dom)
            assert is_burst is False


@pytest.mark.asyncio
async def test_ingestion_suppresses_known_device_alert_and_benign_burst_noise(temp_storage):
    settings = Settings()
    settings.admission.enabled = True
    settings.admission.notify_on_new_device = True

    # Pre-register trusted work PC with MAC at old IP .228
    temp_storage.upsert_device(
        ip="192.168.1.228",
        mac="AA:BB:CC:11:22:33",
        hostname="PC Lavoro Unilever",
        category="COMPUTER",
        icon="💻",
        default_status="APPROVED",
    )

    heuristics = HeuristicsEngine(rate_burst_threshold=3, rate_window_sec=60)
    gemini = MagicMock()
    gemini.classify_domain = AsyncMock(
        return_value=DomainClassification(
            classification="BENIGN",
            risk_score=0.10,
            summary="Traffico aziendale legittimo",
            suggested_rule="",
        )
    )

    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    dispatcher.send_new_device_alert = AsyncMock(return_value=True)
    dispatcher.inject_adguard_rule = AsyncMock(return_value=True)
    dispatcher.device_resolver = MagicMock()
    dispatcher.device_resolver.resolve = AsyncMock(
        return_value=DeviceInfo(
            ip="192.168.1.229",
            name="PC Lavoro Unilever",
            icon="💻",
            device_type="COMPUTER",
            display_name="💻 PC Lavoro Unilever (192.168.1.229)",
            mac="AA:BB:CC:11:22:33",
            is_known_static=False,
        )
    )

    worker = IngestionWorker(
        settings,
        temp_storage,
        heuristics,
        gemini,
        dispatcher,
        ip_intel=ThreatIPIndex(auto_load=False),
    )

    # Burst across multiple subdomains of corp.example from work PC at new IP .229
    entries = []
    for idx, sub in enumerate(["cdp.corp.example", "cdp.corp.example", "cdp.corp.example", "wpad2.corp.example", "zpa.corp.example"]):
        entries.append(
            {
                "time": f"2026-11-25T08:00:0{idx}Z",
                "reason": "NotFilteredNotFound",
                "client": "192.168.1.229",
                "question": {"name": sub},
            }
        )

    await worker._process_entries(entries)

    # Known trusted device moving DHCP IP must NOT trigger a new-device alert
    dispatcher.send_new_device_alert.assert_not_awaited()
    # Benign burst must NOT send any mobile push alert and must only consult Gemini once for the apex burst
    dispatcher.send_mobile_alert.assert_not_awaited()
    assert gemini.classify_domain.await_count == 1


@pytest.mark.asyncio
async def test_ingestion_notifies_telemetry_burst_only_once(temp_storage):
    settings = Settings()
    settings.admission.enabled = False
    heuristics = HeuristicsEngine(rate_burst_threshold=3, rate_window_sec=60)
    gemini = MagicMock()
    gemini.classify_domain = AsyncMock(
        return_value=DomainClassification(
            classification="TELEMETRY",
            risk_score=0.55,
            summary="Telemetria smart TV",
            suggested_rule="||eic-gfts.lge.com^$client=192.168.1.185",
        )
    )

    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    dispatcher.send_new_device_alert = AsyncMock(return_value=True)
    dispatcher.inject_adguard_rule = AsyncMock(return_value=True)
    dispatcher.device_resolver = MagicMock()
    dispatcher.device_resolver.resolve = AsyncMock(
        return_value=DeviceInfo(
            ip="192.168.1.185",
            name="LGwebOSTV.home",
            icon="📺",
            device_type="SMART_TV",
            display_name="📺 LGwebOSTV.home (192.168.1.185)",
        )
    )

    worker = IngestionWorker(
        settings,
        temp_storage,
        heuristics,
        gemini,
        dispatcher,
        ip_intel=ThreatIPIndex(auto_load=False),
    )

    batch1 = [
        {"time": f"2026-11-25T10:00:0{i}Z", "reason": "NotFilteredNotFound", "client": "192.168.1.185", "question": {"name": "eic-gfts.lge.com"}}
        for i in range(4)
    ]
    await worker._process_entries(batch1)
    assert dispatcher.send_mobile_alert.await_count == 1

    # Simulate cache expiry (>10m) and second burst: persistent 7d cooldown must keep it silent
    worker._notified_cache.clear()
    batch2 = [
        {"time": f"2026-11-25T11:00:0{i}Z", "reason": "NotFilteredNotFound", "client": "192.168.1.185", "question": {"name": "eic-gfts.lge.com"}}
        for i in range(4)
    ]
    await worker._process_entries(batch2)
    assert dispatcher.send_mobile_alert.await_count == 1


@pytest.mark.asyncio
async def test_audit_detects_dns_hardening_and_doh_bypass(temp_storage):
    settings = Settings()
    resolver = DeviceResolver(settings, storage=temp_storage)
    audit = NetworkAuditEngine(settings, temp_storage, resolver)

    def _mock_get(url, **kwargs):
        resp = AsyncMock()
        resp.status = 200
        if url.endswith("/control/status"):
            resp.json = AsyncMock(return_value={"running": True})
        elif url.endswith("/control/filtering/status"):
            resp.json = AsyncMock(return_value={"enabled": True, "user_rules": ["||bad^"]})
        elif url.endswith("/control/dns_info"):
            resp.json = AsyncMock(
                return_value={
                    "dnssec_enabled": True,
                    "disable_ipv6": False,
                    "upstream_dns": ["127.0.0.1:5335"],
                }
            )
        elif "/control/querylog" in url:
            resp.json = AsyncMock(
                return_value={
                    "data": [
                        {
                            "reason": "NotFilteredNotFound",
                            "client": "192.168.1.185",
                            "question": {"name": "dns.google"},
                        }
                    ]
                }
            )
        return _MockAsyncCtx(resp)

    mock_session = MagicMock()
    mock_session.get.side_effect = _mock_get

    dns_res = await audit.audit_dns_health(mock_session)
    assert dns_res["dnssec_enabled"] is True
    assert dns_res["recursive_upstream"] is True

    threats_res = await audit.audit_threat_backtracking(mock_session)
    assert any(q["type"] == "DOH_BYPASS_ATTEMPT" and q["domain"] == "dns.google" for q in threats_res["flagged_queries"])


@pytest.mark.asyncio
async def test_audit_ignores_already_blocked_queries(temp_storage):
    settings = Settings()
    resolver = DeviceResolver(settings, storage=temp_storage)
    audit = NetworkAuditEngine(settings, temp_storage, resolver)

    def _mock_get(url, **kwargs):
        resp = AsyncMock()
        resp.status = 200
        if "/control/querylog" in url:
            resp.json = AsyncMock(
                return_value={
                    "data": [
                        {
                            "reason": "FilteredBlackList",
                            "client": "192.168.1.210",
                            "question": {"name": "es.info.lgsmartad.com"},
                        }
                    ]
                }
            )
        return _MockAsyncCtx(resp)

    mock_session = MagicMock()
    mock_session.get.side_effect = _mock_get

    threats_res = await audit.audit_threat_backtracking(mock_session)
    assert threats_res["threats_found"] == 0
