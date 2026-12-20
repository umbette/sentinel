import pytest
from unittest.mock import patch
from src.config import Settings
from src.device_resolver import DeviceResolver
from src.audit import NetworkAuditEngine

@pytest.fixture
def audit_engine(temp_storage):
    settings = Settings()
    resolver = DeviceResolver(settings)
    return NetworkAuditEngine(settings, temp_storage, resolver)

@pytest.mark.asyncio
async def test_audit_devices_baseline_and_storage(audit_engine, temp_storage):
    # Honest cold-start: empty storage returns 0 devices without fabricating sample hosts
    res = await audit_engine.audit_devices(session=None)
    assert res["total_devices"] == 0
    assert res["approved_count"] == 0
    assert res["pending_count"] == 0
    assert res["devices"] == []

    # Add real approved and pending devices
    temp_storage.upsert_device(
        ip="192.168.1.1",
        hostname="Router Gateway",
        category="GATEWAY",
        icon="🌐",
        default_status="APPROVED"
    )
    temp_storage.upsert_device(
        ip="192.168.1.185",
        hostname="Unknown ESP32 Board",
        category="IOT",
        icon="💡",
        default_status="PENDING"
    )

    res2 = await audit_engine.audit_devices(session=None)
    assert res2["total_devices"] == 2
    assert res2["approved_count"] == 1
    assert res2["pending_count"] == 1
    assert any(d["ip"] == "192.168.1.185" and d["approval_status"] == "PENDING" for d in res2["devices"])

@pytest.mark.asyncio
async def test_probe_port(audit_engine):
    # Closed / non-listening port on loopback should return False quickly
    is_open = await audit_engine.probe_port("127.0.0.1", 59999, timeout=0.1)
    assert is_open is False

@pytest.mark.asyncio
async def test_audit_vulnerabilities_detection(audit_engine):
    devices = [
        {"ip": "192.168.1.1", "hostname": "Router Gateway"},
        {"ip": "192.168.1.50", "hostname": "Generic Camera"}
    ]

    # Mock probe_port so that port 23 is open on 192.168.1.50 and port 1900 on 192.168.1.1
    async def mock_probe(ip, port, timeout=0.25):
        if ip == "192.168.1.50" and port == 23:
            return True
        if ip == "192.168.1.1" and port == 1900:
            return True
        return False

    with patch.object(audit_engine, "probe_port", side_effect=mock_probe):
        res = await audit_engine.audit_vulnerabilities(devices, check_ports=True)
        assert res["open_ports_count"] == 2
        assert res["high_risk_count"] == 2
        assert res["upnp_detected"] is True
        services = [e["service"] for e in res["exposures"]]
        assert "Telnet" in services
        assert "UPnP SSDP" in services

@pytest.mark.asyncio
async def test_audit_threat_backtracking(audit_engine, temp_storage):
    # Record an unresolved candidate in storage
    temp_storage.record_candidate(
        domain="exfiltration.stealth-c2.cc",
        client_ip="192.168.1.104",
        entropy=4.12,
        classification="C2_BOTNET",
        summary="Beaconing to known Badbox proxy network",
        status="PENDING"
    )

    res = await audit_engine.audit_threat_backtracking(session=None)
    assert res["threats_found"] >= 1
    assert any(t["domain"] == "exfiltration.stealth-c2.cc" for t in res["flagged_queries"])

@pytest.mark.asyncio
async def test_audit_dns_health(audit_engine):
    # Without session, should return degraded/offline notice
    res = await audit_engine.audit_dns_health(session=None)
    assert "dns_healthy" in res
    assert "latency_ms" in res

@pytest.mark.asyncio
async def test_run_audit_end_to_end_scoring_and_report(audit_engine, temp_storage):
    # Run full audit in offline/mock mode
    report = await audit_engine.run_audit(session=None, check_ports=False)

    assert "health_score" in report
    assert 0 <= report["health_score"] <= 100
    assert "status_text" in report
    assert "status_badge" in report
    assert "recommendations" in report
    assert len(report["recommendations"]) > 0

    # Verify report is persisted in database
    latest = temp_storage.get_latest_audit()
    assert latest is not None
    assert latest["health_score"] == report["health_score"]
    assert latest["report"]["status_badge"] == report["status_badge"]


class _FakeResp:
    def __init__(self, payload):
        self.status = 200
        self._payload = payload

    async def json(self):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    def __init__(self, payload):
        self.payload = payload

    def get(self, url, **kwargs):
        return _FakeResp(self.payload)


@pytest.mark.asyncio
async def test_audit_devices_names_from_persistent_adguard_clients(audit_engine, temp_storage):
    # Named (persistent) AdGuard clients list addresses in "ids", not "ip": a device that never
    # queries AdGuard must still get its name from them.
    temp_storage.upsert_device(ip="192.168.1.161", mac="", hostname="192.168.1.161")
    payload = {
        "clients": [
            {"name": "Console di casa", "ids": ["192.168.1.161", "02:00:00:00:00:61", "10.0.0.0/24", "tag-id"]},
        ],
        "auto_clients": [{"ip": "192.168.1.170", "name": "auto-host", "source": "ARP"}],
    }
    res = await audit_engine.audit_devices(session=_FakeSession(payload))
    by_ip = {d["ip"]: d for d in res["devices"]}
    assert by_ip["192.168.1.161"]["hostname"] == "Console di casa"
    assert by_ip["192.168.1.161"]["mac"] == "02:00:00:00:00:61"
    assert by_ip["192.168.1.170"]["hostname"] == "auto-host"
    assert "10.0.0.0/24" not in by_ip and "tag-id" not in by_ip
    assert "02:00:00:00:00:61" not in by_ip


@pytest.mark.asyncio
async def test_named_adguard_client_replaces_detected_name(audit_engine, temp_storage):
    # A name the user gave in AdGuard wins over an auto-detected one; an auto client's name does not.
    temp_storage.upsert_device(ip="192.168.1.143", hostname="Amazon Media Device", category="SMART_DEVICE")
    temp_storage.upsert_device(ip="192.168.1.150", hostname="Kitchen-Speaker.home")
    payload = {
        "clients": [{"name": "Echo Dot 2", "ids": ["192.168.1.143"]}],
        "auto_clients": [{"ip": "192.168.1.150", "name": "other-name", "source": "rDNS"}],
    }
    res = await audit_engine.audit_devices(session=_FakeSession(payload))
    by_ip = {d["ip"]: d for d in res["devices"]}
    assert by_ip["192.168.1.143"]["hostname"] == "Echo Dot 2"
    assert by_ip["192.168.1.143"]["category"] == "SMART_DEVICE"  # a specific category is kept
    assert by_ip["192.168.1.150"]["hostname"] == "Kitchen-Speaker.home"


def test_reassigned_ip_parks_previous_device(temp_storage):
    # Kindle and laptop swap DHCP addresses: neither may inherit the other's name or status.
    temp_storage.upsert_device(ip="192.168.1.229", mac="02:00:00:00:00:01", hostname="Work laptop", category="COMPUTER")
    temp_storage.set_device_status("192.168.1.229", "BLOCKED")
    temp_storage.upsert_device(ip="192.168.1.230", mac="02:00:00:00:00:02", hostname="Kindle")

    # The Kindle now answers on .229
    is_new, rec = temp_storage.upsert_device(ip="192.168.1.229", mac="02:00:00:00:00:02", hostname="")
    assert is_new is False
    assert rec["hostname"] == "Kindle" and rec["mac"] == "02:00:00:00:00:02"
    assert rec["approval_status"] == "APPROVED"
    ips = {d["ip"] for d in temp_storage.get_devices()}
    assert ips == {"192.168.1.229"}  # the laptop is parked, not listed

    # The laptop reappears on .230 and gets its identity back, BLOCKED included
    is_new, rec = temp_storage.upsert_device(ip="192.168.1.230", mac="02:00:00:00:00:01", hostname="")
    assert is_new is False
    assert rec["hostname"] == "Work laptop" and rec["approval_status"] == "BLOCKED"
    assert {d["ip"] for d in temp_storage.get_devices()} == {"192.168.1.229", "192.168.1.230"}

    # A never-seen MAC taking a known IP is a new device
    is_new, rec = temp_storage.upsert_device(ip="192.168.1.230", mac="02:00:00:00:00:03", hostname="")
    assert is_new is True and rec["hostname"] == ""


@pytest.mark.asyncio
async def test_resolver_ignores_stored_name_when_ip_changed_hands(temp_storage, monkeypatch):
    import src.device_resolver as resolver_mod
    from src.config import Settings
    temp_storage.upsert_device(ip="192.168.1.229", mac="02:00:00:00:00:01", hostname="Work laptop")
    monkeypatch.setattr(resolver_mod, "_read_arp_mac_table", lambda *a, **k: {"192.168.1.229": "02:00:00:00:00:02"})
    resolver = resolver_mod.DeviceResolver(Settings(), storage=temp_storage)
    dev = await resolver.resolve("192.168.1.229", None)
    assert dev.name != "Work laptop"
    assert dev.mac == "02:00:00:00:00:02"


@pytest.mark.asyncio
async def test_threat_backtracking_skips_domains_with_a_decision(audit_engine, temp_storage):
    from unittest.mock import AsyncMock, MagicMock

    # A high-entropy name the user explicitly allowed (e.g. their own VPN's DNS name)
    allowed = "host.tailq7x9k2z.example-vpn.net"
    suspicious = "q7x9k2zv8w3m.example-dga.net"
    temp_storage.record_decision("*.tailq7x9k2z.example-vpn.net", "GLOBAL", "ALLOW", notes="own VPN")

    class _Ctx:
        def __init__(self, resp):
            self.resp = resp

        async def __aenter__(self):
            return self.resp

        async def __aexit__(self, *a):
            return False

    def _get(url, **kwargs):
        resp = MagicMock(status=200)
        resp.json = AsyncMock(return_value={"data": [
            {"reason": "NotFilteredNotFound", "client": "192.168.1.10", "question": {"name": allowed}},
            {"reason": "NotFilteredNotFound", "client": "192.168.1.10", "question": {"name": suspicious}},
        ]})
        return _Ctx(resp)

    session = MagicMock()
    session.get.side_effect = _get
    with patch.object(audit_engine.heuristics, "evaluate_entropy", return_value=(True, 3.9, "")):
        res = await audit_engine.audit_threat_backtracking(session)
    flagged = {q["domain"] for q in res["flagged_queries"]}
    assert allowed not in flagged
    assert suspicious in flagged
