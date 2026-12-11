import pytest
from unittest.mock import AsyncMock, MagicMock

from src.guarded_allow import (
    NO_APP_SESSION,
    UNEXPECTED_CLIENT,
    GuardedAllowMonitor,
    GuardedRule,
    load_rules,
)

PC = "192.168.1.50"
RULE = GuardedRule(
    name="DeFi app",
    domains=["polygon.drpc.org", "gateway.tenderly.co"],
    context=["app.example-defi.com", "metamask.io"],
    clients=[PC],
    window_minutes=15,
)


def test_rpc_used_during_app_session_is_silent():
    m = GuardedAllowMonitor([RULE])
    assert m.observe(1000, PC, "app.example-defi.com") is None
    assert m.observe(1010, PC, "polygon.drpc.org") is None
    assert m.observe(1020, PC, "mainnet.gateway.tenderly.co") is None  # subdomain of a guarded domain


def test_long_session_is_kept_alive_by_its_own_rpc_traffic():
    m = GuardedAllowMonitor([RULE])
    m.observe(0, PC, "api.metamask.io")
    for t in range(600, 3 * 3600, 600):  # every 10 minutes for 3 hours, context cached by the browser
        assert m.observe(t, PC, "polygon.drpc.org") is None


def test_rpc_without_app_session_alerts_once():
    m = GuardedAllowMonitor([RULE])
    alert = m.observe(5000, PC, "polygon.drpc.org")
    assert alert is not None and alert.kind == NO_APP_SESSION and alert.client_ip == PC
    assert m.observe(5100, PC, "polygon.drpc.org") is None  # cooldown


def test_session_expires_after_window():
    m = GuardedAllowMonitor([RULE])
    m.observe(0, PC, "app.example-defi.com")
    alert = m.observe(16 * 60 + 1, PC, "polygon.drpc.org")
    assert alert is not None and alert.kind == NO_APP_SESSION


def test_other_device_using_guarded_domain_alerts():
    m = GuardedAllowMonitor([RULE])
    m.observe(0, "192.168.1.60", "app.example-defi.com")
    alert = m.observe(10, "192.168.1.60", "polygon.drpc.org")
    assert alert is not None and alert.kind == UNEXPECTED_CLIENT


def test_unrelated_domains_and_lookalikes_are_ignored():
    m = GuardedAllowMonitor([RULE])
    assert m.observe(0, PC, "example.com") is None
    assert m.observe(1, PC, "notpolygon.drpc.org.evil.com") is None
    assert m.observe(2, PC, "xpolygon.drpc.org") is None


def test_load_rules_missing_or_bad_file(tmp_path):
    assert load_rules(str(tmp_path / "missing.yaml")) == []
    bad = tmp_path / "bad.yaml"
    bad.write_text("rules: [::", encoding="utf-8")
    assert load_rules(str(bad)) == []


def test_load_rules_normalises(tmp_path):
    f = tmp_path / "g.yaml"
    f.write_text(
        "rules:\n"
        "  - name: X\n"
        "    domains: [Polygon.DRPC.org.]\n"
        "    context: [App.Example.com]\n"
        "    clients: [192.168.1.50]\n"
        "  - name: empty\n"
        "    domains: []\n",
        encoding="utf-8",
    )
    rules = load_rules(str(f))
    assert len(rules) == 1
    assert rules[0].domains == ["polygon.drpc.org"] and rules[0].context == ["app.example.com"]


@pytest.mark.asyncio
async def test_ingestion_alerts_on_allowlisted_query_outside_session(temp_storage, heuristics):
    import datetime
    from src.config import Settings
    from src.ingestion import IngestionWorker

    dispatcher = MagicMock()
    dispatcher.send_security_alert = AsyncMock(return_value=True)
    worker = IngestionWorker(
        Settings(), temp_storage, heuristics, MagicMock(), dispatcher,
        guarded=GuardedAllowMonitor([RULE]),
    )
    t = datetime.datetime(2026, 12, 11, 3, 0, tzinfo=datetime.timezone.utc)
    entry = {"client": PC, "question": {"name": "polygon.drpc.org"}, "reason": "NotFilteredWhiteList"}
    await worker._analyse_entries([(t, entry)], {}, {})
    dispatcher.send_security_alert.assert_awaited_once()
    assert "polygon.drpc.org" in dispatcher.send_security_alert.await_args.kwargs["message"]
