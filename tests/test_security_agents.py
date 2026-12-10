"""Tests for SecurityAuditWorker (scheduled audit) and AccessLogAgent (intrusion log monitor)."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp.test_utils import TestClient, TestServer

from src.access_monitor import AccessLogAgent, is_external_ip, is_multicast_or_noise_traffic
from src.audit import NetworkAuditEngine, SecurityAuditWorker
from src.config import Settings
from src.dashboard import SentinelDashboard
from src.device_resolver import DeviceInfo, DeviceResolver
from src.dispatcher import Dispatcher


@pytest.mark.asyncio
async def test_security_audit_worker_alerts_only_when_degraded_and_deduplicates(temp_storage):
    settings = Settings()
    settings.audit.alert_score_threshold = 75
    settings.audit.alert_cooldown_sec = 3600
    settings.audit.check_ports = False

    audit_engine = MagicMock(spec=NetworkAuditEngine)
    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    dispatcher.send_security_alert = AsyncMock(return_value=True)

    # 1. Healthy report -> NO alert
    audit_engine.run_audit = AsyncMock(return_value={
        "health_score": 95,
        "status_badge": "EXCELLENT",
        "vulnerabilities_audit": {"open_ports_count": 0, "exposures": []},
        "threats_audit": {"threats_found": 0},
        "dns_audit": {"dns_healthy": True, "filtering_enabled": True},
        "recommendations": ["Tutto ok"],
    })
    worker = SecurityAuditWorker(settings, temp_storage, audit_engine, dispatcher)
    await worker.run_once()
    assert worker.runs_count == 1
    assert temp_storage.get_checkpoint("last_audit_run") is not None
    dispatcher.send_security_alert.assert_not_awaited()

    # 2. Degraded report -> sends alert once, then deduplicated on repeat
    audit_engine.run_audit = AsyncMock(return_value={
        "health_score": 60,
        "status_badge": "WARNING",
        "vulnerabilities_audit": {"open_ports_count": 1, "exposures": [{"port": 23, "severity": "CRITICAL"}]},
        "threats_audit": {"threats_found": 1},
        "dns_audit": {"dns_healthy": True, "filtering_enabled": True},
        "recommendations": ["Porta Telnet aperta"],
    })
    await worker.run_once()
    assert dispatcher.send_security_alert.await_count == 1

    await worker.run_once()
    assert dispatcher.send_security_alert.await_count == 1


@pytest.mark.asyncio
async def test_access_log_agent_detects_attacks_and_filters_noise(tmp_path, temp_storage):
    auth_log = tmp_path / "auth.log"
    f2b_log = tmp_path / "fail2ban.log"
    ufw_log = tmp_path / "ufw.log"
    ha_log = tmp_path / "home-assistant.log"

    settings = Settings()
    settings.access_monitor.auth_log_path = str(auth_log)
    settings.access_monitor.fail2ban_log_path = str(f2b_log)
    settings.access_monitor.ufw_log_path = str(ufw_log)
    settings.access_monitor.ha_log_path = str(ha_log)
    settings.access_monitor.ssh_fail_threshold = 4
    settings.access_monitor.ha_fail_threshold = 3
    settings.access_monitor.ufw_scan_ports_threshold = 4
    settings.access_monitor.alert_cooldown_sec = 3600

    dispatcher = MagicMock()
    dispatcher.send_security_alert = AsyncMock(return_value=True)

    # Create empty files first so agent starts from offset 0
    for p in (auth_log, f2b_log, ufw_log, ha_log):
        p.write_text("", encoding="utf-8")

    agent = AccessLogAgent(settings, temp_storage, dispatcher)
    assert await agent.scan_once() == 0

    # Append mixed attack & benign lines
    auth_log.write_text(
        "\n".join([
            "2026-12-02T21:00:01+00:00 host CRON[100]: pam_unix(cron:session): session opened for user root",
            "2026-12-02T21:00:02+00:00 host sshd[101]: Failed password for invalid user admin from 185.220.101.5 port 55100 ssh2",
            "2026-12-02T21:00:03+00:00 host sshd[102]: Failed password for invalid user root from 185.220.101.5 port 55101 ssh2",
            "2026-12-02T21:00:04+00:00 host sshd[103]: Invalid user deploy from 185.220.101.5 port 55102",
            "2026-12-02T21:00:05+00:00 host sshd[104]: Failed password for umbette from 185.220.101.5 port 55103 ssh2",
            "2026-12-02T21:00:06+00:00 host sshd[105]: Accepted publickey for umbette from 192.168.1.50 port 51111 ssh2",
            "2026-12-02T21:00:07+00:00 host sshd[106]: Accepted publickey for umbette from 81.100.10.20 port 52222 ssh2",
        ]) + "\n",
        encoding="utf-8",
    )
    f2b_log.write_text(
        "2026-12-02 21:00:09,000 fail2ban.filter [159]: INFO [sshd] Found 185.220.101.5 - 2026-12-02 21:00:09\n"
        "2026-12-02 21:00:10,123 fail2ban.actions [159]: NOTICE [sshd] Ban 185.220.101.5\n",
        encoding="utf-8",
    )
    ha_log.write_text(
        "\n".join([
            "2026-12-02 21:01:00 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from scanner (198.51.100.77).",
            "2026-12-02 21:01:02 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from scanner (198.51.100.77).",
            "2026-12-02 21:01:04 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from scanner (198.51.100.77).",
        ]) + "\n",
        encoding="utf-8",
    )
    ufw_log.write_text(
        "\n".join([
            # Harmless IGMP/SSDP multicast noise -> must be ignored
            "2026-12-02T21:01:00+00:00 host kernel: [UFW BLOCK] IN=wlp2s0 OUT= SRC=0.0.0.0 DST=224.0.0.1 PROTO=2",
            "2026-12-02T21:01:01+00:00 host kernel: [UFW BLOCK] IN=wlp2s0 OUT= SRC=fe80::1 DST=ff02::c PROTO=UDP SPT=5000 DPT=1900",
            # Real port scan across 4 distinct ports from external IP
            "2026-12-02T21:01:02+00:00 host kernel: [UFW BLOCK] IN=wlp2s0 OUT= SRC=45.33.32.156 DST=192.168.1.198 PROTO=TCP SPT=40000 DPT=22",
            "2026-12-02T21:01:03+00:00 host kernel: [UFW BLOCK] IN=wlp2s0 OUT= SRC=45.33.32.156 DST=192.168.1.198 PROTO=TCP SPT=40001 DPT=80",
            "2026-12-02T21:01:04+00:00 host kernel: [UFW BLOCK] IN=wlp2s0 OUT= SRC=45.33.32.156 DST=192.168.1.198 PROTO=TCP SPT=40002 DPT=443",
            "2026-12-02T21:01:05+00:00 host kernel: [UFW BLOCK] IN=wlp2s0 OUT= SRC=45.33.32.156 DST=192.168.1.198 PROTO=TCP SPT=40003 DPT=3389",
        ]) + "\n",
        encoding="utf-8",
    )

    alerts = await agent.scan_once()
    # Expect: SSH_BRUTE_FORCE (185.220.101.5), EXTERNAL_SSH_LOGIN (203.0.113.44),
    # FAIL2BAN_BAN (185.220.101.5), HA_LOGIN_ATTACK (198.51.100.77), PORT_SCAN (45.33.32.156)
    assert alerts == 5
    events = temp_storage.get_recent_access_events(limit=10)
    event_types = {e["event_type"] for e in events}
    assert event_types == {"SSH_BRUTE_FORCE", "EXTERNAL_SSH_LOGIN", "FAIL2BAN_BAN", "HA_LOGIN_ATTACK", "PORT_SCAN"}
    assert all(e["source_ip"] != "192.168.1.50" for e in events)

    # Re-scanning with no new lines or repeated same IP must emit 0 alerts (offset + cooldown)
    assert await agent.scan_once() == 0

    # Simulate log rotation (truncate & write a new Fail2ban ban for new IP)
    f2b_log.write_text(
        "2026-12-02 21:05:00,000 fail2ban.actions [159]: NOTICE [sshd] Ban 198.51.100.99\n",
        encoding="utf-8",
    )
    assert await agent.scan_once() == 1


@pytest.mark.asyncio
async def test_ignora_access_action_sets_cooldown(temp_storage):
    settings = Settings()
    dispatcher = Dispatcher(settings, temp_storage)
    dispatcher.get_session = AsyncMock(return_value=MagicMock())  # MagicMock supports "async with"
    await dispatcher._handle_notification_action("IGNORA_ACCESS::PORT_SCAN::45.33.32.156")
    assert temp_storage.is_in_cooldown("access:PORT_SCAN:45.33.32.156", "GLOBAL") is True


def test_ip_helpers():
    assert is_external_ip("185.220.101.5") is True
    assert is_external_ip("192.168.1.50") is False
    assert is_external_ip("100.64.0.5") is False
    assert is_external_ip("127.0.0.1") is False
    assert is_multicast_or_noise_traffic("0.0.0.0", "224.0.0.1", "2") is True
    assert is_multicast_or_noise_traffic("fe80::1", "ff02::c", "UDP") is True
    assert is_multicast_or_noise_traffic("45.33.32.156", "192.168.1.198", "TCP") is False


@pytest.mark.asyncio
async def test_dashboard_security_agents_endpoint(temp_storage):
    settings = Settings()
    resolver = DeviceResolver(settings, storage=temp_storage)
    temp_storage.record_access_event(
        source_log="auth.log",
        event_type="SSH_BRUTE_FORCE",
        severity="CRITICAL",
        source_ip="185.220.101.5",
        summary="5 tentativi falliti",
    )
    dash = SentinelDashboard(settings, temp_storage, resolver)
    async with TestClient(TestServer(dash.app)) as client:
        resp = await client.get("/api/security/agents")
        assert resp.status == 200
        data = await resp.json()
        assert "audit_agent" in data
        assert "access_monitor" in data
        assert "gemini_usage" in data
        assert data["access_monitor"]["summary_24h"]["total"] == 1
        assert len(data["access_monitor"]["recent_events"]) == 1


@pytest.mark.asyncio
async def test_audit_backtracking_skips_resolved_and_benign_candidates(temp_storage):
    settings = Settings()
    resolver = DeviceResolver(settings, storage=temp_storage)
    audit = NetworkAuditEngine(settings, temp_storage, resolver)

    # 1. Resolved via BLOCK decision -> skipped
    temp_storage.record_candidate("eic.tv.wiselg.com", "192.168.1.210", 0.0, "TELEMETRY", "burst", status="NOTIFIED")
    temp_storage.record_decision("eic.tv.wiselg.com", "GLOBAL", "BLOCK")

    # 2. Now known benign -> skipped
    temp_storage.record_candidate("unilever.sharepoint.com", "192.168.1.230", 3.32, "DGA_MALWARE", "old", status="NOTIFIED")

    # 3. Genuine unresolved threat -> MUST be flagged
    temp_storage.record_candidate("x9k2m7q4z8p1w3v6.biz", "192.168.1.150", 4.10, "DGA_MALWARE", "active C2", status="NOTIFIED")

    res = await audit.audit_threat_backtracking(session=None)
    flagged_domains = [q["domain"] for q in res["flagged_queries"]]
    assert "x9k2m7q4z8p1w3v6.biz" in flagged_domains
    assert "eic.tv.wiselg.com" not in flagged_domains
    assert "unilever.sharepoint.com" not in flagged_domains


@pytest.mark.asyncio
async def test_access_log_agent_parses_caddy_json_attacks(tmp_path, temp_storage):
    import json as _json

    caddy_log = tmp_path / "access.log"
    caddy_log.write_text("", encoding="utf-8")

    settings = Settings()
    settings.access_monitor.auth_log_path = str(tmp_path / "missing_auth.log")
    settings.access_monitor.fail2ban_log_path = str(tmp_path / "missing_f2b.log")
    settings.access_monitor.ufw_log_path = str(tmp_path / "missing_ufw.log")
    settings.access_monitor.ha_log_path = str(tmp_path / "missing_ha.log")
    settings.access_monitor.caddy_log_path = str(caddy_log)
    settings.access_monitor.http_auth_fail_threshold = 4

    dispatcher = MagicMock()
    dispatcher.send_security_alert = AsyncMock(return_value=True)
    agent = AccessLogAgent(settings, temp_storage, dispatcher)
    assert await agent.scan_once() == 0

    lines = [
        _json.dumps({"status": 200, "request": {"client_ip": "192.168.1.50", "host": "vault.home.arpa", "uri": "/"}}),
    ]
    for _ in range(4):
        lines.append(_json.dumps({"status": 400, "request": {"client_ip": "185.220.101.5", "host": "vault.home.arpa", "uri": "/identity/connect/token"}}))
    for p in ("/.env", "/.git/config", "/wp-login.php"):
        lines.append(_json.dumps({"status": 404, "request": {"client_ip": "45.33.32.156", "host": "ha.home.arpa", "uri": p}}))

    caddy_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    alerts = await agent.scan_once()
    assert alerts == 2
    ev_types = {e["event_type"] for e in temp_storage.get_recent_access_events(limit=10)}
    assert ev_types == {"HTTP_AUTH_BRUTE_FORCE", "HTTP_PROBE_SCAN"}


def test_l2_arp_spoofing_and_host_metrics(tmp_path, temp_storage):
    settings = Settings()
    resolver = DeviceResolver(settings, storage=temp_storage)
    audit = NetworkAuditEngine(settings, temp_storage, resolver)

    arp = tmp_path / "arp"
    loadavg = tmp_path / "loadavg"
    meminfo = tmp_path / "meminfo"

    arp.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         02:00:00:00:00:01     *        wlp2s0\n"
        "192.168.1.210    0x1         0x2         60:75:6c:96:23:e8     *        wlp2s0\n",
        encoding="utf-8",
    )
    loadavg.write_text("0.42 0.38 0.35 1/412 12345\n", encoding="utf-8")
    meminfo.write_text("MemTotal:        8000000 kB\nMemAvailable:    4000000 kB\n", encoding="utf-8")

    res1 = audit.audit_l2_and_host_health(str(arp), str(loadavg), str(meminfo))
    assert res1["l2_arp"]["arp_devices"] == 2
    assert res1["l2_arp"]["spoof_alerts"] == []
    assert res1["host_metrics"]["load_1m"] == 0.42
    assert res1["host_metrics"]["mem_used_pct"] == 50.0

    # Simulate gateway MAC change (ARP spoofing)
    arp.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlp2s0\n",
        encoding="utf-8",
    )
    res2 = audit.audit_l2_and_host_health(str(arp), str(loadavg), str(meminfo))
    assert len(res2["l2_arp"]["spoof_alerts"]) == 1


def test_shield_state_persistence_roundtrip():
    from src.device_shield import export_shield_states, get_shield_status, load_shield_states, set_shield_status

    set_shield_status("smart_tv", "DISABLED")
    snap = export_shield_states()
    assert snap["smart_tv"]["status"] == "DISABLED"

    set_shield_status("smart_tv", "ACTIVE")
    assert get_shield_status("smart_tv")["status"] == "ACTIVE"

    load_shield_states(snap)
    assert get_shield_status("smart_tv")["status"] == "DISABLED"
    set_shield_status("smart_tv", "ACTIVE")


@pytest.mark.asyncio
async def test_ingestion_async_triage_queue_worker(temp_storage):
    import asyncio
    from src.gemini_client import DomainClassification
    from src.heuristics import HeuristicsEngine
    from src.ingestion import IngestionWorker
    from src.ip_intel import ThreatIPIndex

    settings = Settings()
    heuristics = HeuristicsEngine(rate_burst_threshold=3, rate_window_sec=60)
    gemini = MagicMock()
    gemini.classify_domain = AsyncMock(
        return_value=DomainClassification(
            classification="BENIGN", risk_score=0.05, summary="ok", suggested_rule=""
        )
    )
    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    dispatcher.device_resolver = MagicMock()
    dispatcher.device_resolver.resolve = AsyncMock(
        return_value=DeviceInfo(
            ip="192.168.1.100",
            name="PC",
            icon="💻",
            device_type="COMPUTER",
            display_name="💻 PC (192.168.1.100)",
            mac="",
            is_known_static=True,
        )
    )

    worker = IngestionWorker(
        settings, temp_storage, heuristics, gemini, dispatcher, ip_intel=ThreatIPIndex(auto_load=False)
    )
    worker._triage_workers = [asyncio.create_task(worker._triage_worker(0))]
    try:
        entries = [
            {
                "time": f"2026-12-02T22:00:0{i}Z",
                "reason": "NotFilteredNotFound",
                "client": "192.168.1.100",
                "question": {"name": f"sub{i}.queue-test.example"},
            }
            for i in range(3)
        ]
        await worker._process_entries(entries)
        await asyncio.wait_for(worker._triage_queue.join(), timeout=2.0)
        assert gemini.classify_domain.await_count == 1
    finally:
        for w in worker._triage_workers:
            w.cancel()
        await asyncio.gather(*worker._triage_workers, return_exceptions=True)
        worker._triage_workers = []


@pytest.mark.asyncio
async def test_gemini_rate_cap_daily_cap_and_429_circuit_breaker():
    from src.gemini_client import DomainClassification, GeminiClassifier

    gc = GeminiClassifier(
        api_key="dummy",
        model="gemini-4-hydrogen",
        max_calls_per_minute=2,
        max_calls_per_day=3,
        circuit_breaker_sec=120,
    )
    gc._call_gemini_api = AsyncMock(
        return_value=DomainClassification(
            classification="BENIGN", risk_score=0.1, summary="ok", suggested_rule=""
        )
    )

    # First 2 calls succeed (hits per_minute_cap=2)
    res1 = await gc.classify_domain("a.example", "192.168.1.10", 3.5, 1, False)
    res2 = await gc.classify_domain("b.example", "192.168.1.10", 3.5, 1, False)
    assert res1.classification == "BENIGN"
    assert res2.classification == "BENIGN"
    assert gc._call_gemini_api.await_count == 2

    # 3rd call within minute is blocked by per-minute cap -> fallback without calling API
    res3 = await gc.classify_domain("c.example", "192.168.1.10", 3.5, 1, False)
    assert res3.classification == "TELEMETRY"
    assert gc._call_gemini_api.await_count == 2
    assert gc.get_usage_stats()["budget_blocked_calls"] == 1

    # Simulate 429 error -> opens circuit breaker
    gc._call_timestamps.clear()
    gc._call_gemini_api = AsyncMock(side_effect=RuntimeError("429 RESOURCE_EXHAUSTED"))
    await gc.classify_domain("d.example", "192.168.1.10", 3.5, 1, False)
    assert gc.get_usage_stats()["circuit_open"] is True


@pytest.mark.asyncio
async def test_ingestion_dga_flood_fuse_protects_gemini_quota(temp_storage):
    from src.gemini_client import DomainClassification
    from src.heuristics import HeuristicsEngine
    from src.ingestion import IngestionWorker
    from src.ip_intel import ThreatIPIndex

    settings = Settings()
    heuristics = HeuristicsEngine(rate_burst_threshold=50, rate_window_sec=60)
    gemini = MagicMock()
    gemini.classify_domain = AsyncMock(
        return_value=DomainClassification(
            classification="DGA_MALWARE", risk_score=0.9, summary="dga", suggested_rule=""
        )
    )
    dispatcher = MagicMock()
    dispatcher.get_session = AsyncMock(return_value=MagicMock())
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    dispatcher.device_resolver = MagicMock()
    dispatcher.device_resolver.resolve = AsyncMock(
        return_value=DeviceInfo(
            ip="192.168.1.150",
            name="InfectedPC",
            icon="💻",
            device_type="COMPUTER",
            display_name="💻 InfectedPC (192.168.1.150)",
            mac="",
            is_known_static=True,
        )
    )

    worker = IngestionWorker(
        settings, temp_storage, heuristics, gemini, dispatcher, ip_intel=ThreatIPIndex(auto_load=False)
    )
    dga_domains = [
        f"x9k2m7q4z8p1w3v{i}.biz" for i in range(10)
    ]
    entries = [
        {
            "time": f"2026-12-02T22:10:{i:02d}Z",
            "reason": "NotFilteredNotFound",
            "client": "192.168.1.150",
            "question": {"name": dom},
        }
        for i, dom in enumerate(dga_domains)
    ]
    await worker._process_entries(entries)

    # First 4 DGA domains go to Gemini; 5th trips DGA_FLOOD fuse and blocks domains 5..9 from calling Gemini
    assert gemini.classify_domain.await_count == 4
    assert temp_storage.is_in_cooldown("dga_flood", "192.168.1.150") is True
    assert any(
        call.kwargs.get("classification") == "DGA_FLOOD"
        for call in dispatcher.send_mobile_alert.await_args_list
    )
