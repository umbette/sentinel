from unittest.mock import AsyncMock, MagicMock

import pytest

from src.adguard_rules import (
    QUARANTINE_PROBE_HOST,
    AdGuardRuleManager,
    quarantine_rule,
    rule_probe,
    sentinel_rules,
)
from src.audit import NetworkAuditEngine
from src.config import Settings
from src.health import HealthState


def test_rule_probe_shapes():
    assert rule_probe("||evil.com^") == ("evil.com", "")
    assert rule_probe("||evil.com^$client=192.168.1.5") == ("evil.com", "192.168.1.5")
    assert rule_probe(quarantine_rule("192.168.1.5")) == (QUARANTINE_PROBE_HOST, "192.168.1.5")
    assert rule_probe("||*$client=10.0.0.1") == (QUARANTINE_PROBE_HOST, "10.0.0.1")  # legacy form
    for unsupported in ("@@||x.com^", "||a.com^$important", "/regex/", "||*^"):
        assert rule_probe(unsupported) is None


def test_sentinel_rules_only_lists_tagged_lines():
    rules = ["||user.com^", "! sentinel", "||b.com^", "! note", "||c.com^", "! sentinel", "||*^$client=1.2.3.4", "! sentinel"]
    assert sentinel_rules(rules) == ["||b.com^", "||*^$client=1.2.3.4"]


class _Resp:
    def __init__(self, payload, status=200):
        self.status = status
        self._payload = payload

    async def json(self):
        return self._payload

    async def text(self):
        return ""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _manager(responses):
    """AdGuardRuleManager whose session answers check_host / status from ``responses(url)``."""
    session = MagicMock()
    session.get = MagicMock(side_effect=lambda url, **kw: _Resp(responses(url)))
    session.post = MagicMock(return_value=_Resp({}))
    return AdGuardRuleManager(Settings(), session_factory=AsyncMock(return_value=session)), session


@pytest.mark.asyncio
async def test_verify_uses_check_host_with_client():
    mgr, session = _manager(lambda url: {"reason": "FilteredBlackList"})
    assert await mgr.verify(quarantine_rule("192.168.1.9")) is True
    url = session.get.call_args.args[0]
    assert "/control/filtering/check_host?" in url
    assert f"name={QUARANTINE_PROBE_HOST}" in url and "client=192.168.1.9" in url

    mgr2, _ = _manager(lambda url: {"reason": "NotFilteredWhiteList"})
    assert await mgr2.verify("||evil.com^") is False
    assert await mgr2.verify("@@||allowed.com^") is None


@pytest.mark.asyncio
async def test_verify_settled_waits_for_filter_reload_and_flags_ineffective():
    answers = iter([{"reason": "NotFilteredNotFound"}, {"reason": "FilteredBlackList"}])
    mgr, _ = _manager(lambda url: next(answers))
    assert await mgr.verify_settled("||evil.com^", timeout_sec=5, interval_sec=0) is True
    assert mgr.ineffective_rules == []

    mgr2, _ = _manager(lambda url: {"reason": "NotFilteredWhiteList"})
    assert await mgr2.verify_settled("||evil.com^", timeout_sec=0, interval_sec=0) is False
    assert mgr2.ineffective_rules == ["||evil.com^"]


@pytest.mark.asyncio
async def test_verify_all_reports_rules_overridden_by_allowlist():
    def responses(url):
        if url.endswith("/control/filtering/status"):
            return {"user_rules": ["! sentinel", "||blocked.com^", "! sentinel", "||allowlisted.com^", "@@||allowlisted.com^"]}
        return {"reason": "NotFilteredWhiteList" if "allowlisted.com" in url else "FilteredBlackList"}

    mgr, _ = _manager(responses)
    result = await mgr.verify_all()
    assert result["checked"] == 2 and result["enforced"] == 1
    assert result["ineffective"] == ["||allowlisted.com^"]


@pytest.mark.asyncio
async def test_audit_penalizes_and_reports_ineffective_rules(temp_storage):
    rules = MagicMock()
    rules.verify_all = AsyncMock(return_value={"checked": 3, "enforced": 2, "ineffective": ["||x.com^"], "error": None})
    engine = NetworkAuditEngine(Settings(), temp_storage, MagicMock(), adguard_rules=rules)
    engine.audit_devices = AsyncMock(return_value={"devices": [], "pending_count": 0, "total_devices": 0})
    engine.audit_vulnerabilities = AsyncMock(return_value={"exposures": [], "open_ports_count": 0})
    engine.audit_threat_backtracking = AsyncMock(return_value={"threats_found": 0, "flagged_queries": []})
    engine.audit_dns_health = AsyncMock(return_value={"dns_healthy": True, "filtering_enabled": True})
    engine.audit_l2_and_host_health = MagicMock(return_value={"l2_arp": {}, "host_metrics": {}})

    report = await engine.run_audit(check_ports=False)
    assert report["health_score"] == 80
    assert report["rules_audit"]["ineffective"] == ["||x.com^"]
    assert any("NON sono applicate" in r for r in report["recommendations"])

    rules.verify_all = AsyncMock(return_value={"checked": 3, "enforced": 3, "ineffective": [], "error": None})
    report_ok = await engine.run_audit(check_ports=False)
    assert report_ok["health_score"] == 100
    assert "15 scudi" not in report_ok["recommendations"][0]
    assert "3 regole" in report_ok["recommendations"][0]


def test_health_state_staleness_and_errors():
    h = HealthState()
    h.started_at = 1000.0
    h.register("loop", max_age_sec=60)
    assert h.snapshot(now=1030.0)["status"] == "ok"  # grace period after start
    assert h.snapshot(now=1100.0)["status"] == "degraded"  # never reported
    h.ok("loop")
    assert h.healthy
    h.fail("loop", "HTTP 500")
    snap = h.snapshot()
    assert snap["status"] == "degraded" and snap["components"]["loop"]["error"] == "HTTP 500"
    h.ok("loop")
    assert h.healthy
    # Informational components (no max_age) never degrade the service
    h.fail("optional", "x")
    assert h.healthy


def test_container_healthcheck_reads_configured_port(monkeypatch, tmp_path):
    import urllib.error

    from src import healthcheck

    cfg = tmp_path / "config.yaml"
    cfg.write_text("adguard:\n  port: 8080\n# comment\ndashboard:\n  host: \"0.0.0.0\"\n  port: 9999 # console\nstorage:\n  port: 1\n")
    monkeypatch.setenv("SENTINEL_CONFIG", str(cfg))
    seen = {}

    class _Ok:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(url, timeout):
        seen["url"] = url
        return _Ok()

    monkeypatch.setattr(healthcheck.urllib.request, "urlopen", fake_urlopen)
    assert healthcheck.main() == 0
    assert seen["url"] == "http://127.0.0.1:9999/healthz"
    assert healthcheck.dashboard_port(str(tmp_path / "missing.yaml")) == 8087

    def failing(url, timeout):
        raise urllib.error.HTTPError(url, 503, "degraded", None, None)

    monkeypatch.setattr(healthcheck.urllib.request, "urlopen", failing)
    assert healthcheck.main() == 1
