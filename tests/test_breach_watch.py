import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.breach_watch import BreachedService, BreachWatch, load_services
from src.config import Settings
from src.ingestion import IngestionWorker
from src.storage import StorageEngine

TODAY = datetime.date(2026, 12, 16)


def _watch(**kw):
    s = BreachedService(
        name="Example Parking",
        since=kw.get("since", datetime.date(2026, 12, 14)),
        days=kw.get("days", 180),
        official=["exampleparking.com", "exampleclub.com"],
        keywords=["exampleparking"],
    )
    return BreachWatch([s])


def test_lookalikes_are_flagged_official_domains_are_not():
    w = _watch()
    assert w.check("exampleparking.com", TODAY) is None
    assert w.check("www.exampleparking.com", TODAY) is None
    assert w.check("mail.exampleclub.com", TODAY) is None
    hit = w.check("exampleparking-refund.com", TODAY)
    assert hit is not None and hit.service == "Example Parking"
    assert w.check("login.exampleparking.support", TODAY) is not None
    # Keyword must be a whole label part: a longer word that merely contains it is not flagged
    assert w.check("myexampleparkingblog.org", TODAY) is None


def test_punycode_lookalike_letters_are_folded():
    w = _watch()
    # "exаmpleparking" with a Cyrillic "а"
    host = "exаmpleparking-login.com".encode("idna").decode("ascii")
    assert host.startswith("xn--")
    assert w.check(host, TODAY) is not None


def test_watch_window_starts_at_breach_and_expires():
    w = _watch(since=datetime.date(2026, 12, 14), days=30)
    assert w.check("exampleparking-refund.com", datetime.date(2026, 12, 13)) is None
    assert w.check("exampleparking-refund.com", datetime.date(2027, 1, 13)) is not None
    assert w.check("exampleparking-refund.com", datetime.date(2027, 1, 14)) is None


def test_loader_is_safe_and_validates_entries(tmp_path):
    assert load_services(str(tmp_path / "absent.yaml")) == []
    bad = tmp_path / "bad.yaml"
    bad.write_text("services: [unclosed", encoding="utf-8")
    assert load_services(str(bad)) == []
    f = tmp_path / "bw.yaml"
    f.write_text(
        "services:\n"
        "  - name: Example Parking\n"
        "    since: 2026-12-14\n"
        "    official: [ExampleParking.com.]\n"
        "    keywords: [ExampleParking]\n"
        "  - name: missing date\n"
        "    keywords: [foo]\n"
        "  - name: bad days\n"
        "    since: 2026-01-01\n"
        "    days: lots\n"
        "    keywords: [bar]\n",
        encoding="utf-8",
    )
    services = load_services(str(f))
    assert [s.name for s in services] == ["Example Parking", "bad days"]
    assert services[0].official == ["exampleparking.com"]
    assert services[0].keywords == ["exampleparking"]
    assert services[1].days == 180


@pytest.mark.asyncio
async def test_ingestion_alerts_once_per_domain_and_client(tmp_path):
    dispatcher = MagicMock()
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    heuristics = MagicMock()
    heuristics.record_query_and_check_burst.return_value = (False, 1)
    heuristics.evaluate_entropy.return_value = (False, 1.0, "")
    worker = IngestionWorker(
        Settings(), StorageEngine(str(tmp_path / "w.db")), heuristics, MagicMock(), dispatcher,
        ip_intel=MagicMock(total_entries=0),
        breach_watch=_watch(since=datetime.date.today() - datetime.timedelta(days=1)),
    )
    entries = [
        {"question": {"name": "exampleparking-refund.com"}, "client": "127.0.0.1",
         "time": t, "reason": "NotFilteredNotFound"}
        for t in ("2026-12-16T10:00:00Z", "2026-12-16T10:05:00Z")
    ]
    with patch("src.ingestion.evaluate_device_shield", return_value=None):
        await worker._process_entries(entries)
    assert dispatcher.send_mobile_alert.await_count == 1
    kwargs = dispatcher.send_mobile_alert.await_args.kwargs
    assert kwargs["classification"] == "BREACH_PHISHING"
    assert "Example Parking" in kwargs["summary"]
