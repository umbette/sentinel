from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.alert_exemptions import AlertExemption, find_exemption, load_exemptions
from src.config import Settings
from src.device_shield import DeviceShieldMatch, evaluate_device_shield
from src.ingestion import IngestionWorker
from src.storage import StorageEngine


def test_missing_or_bad_file_means_no_exemptions(tmp_path):
    assert load_exemptions(str(tmp_path / "absent.yaml")) == []
    bad = tmp_path / "bad.yaml"
    bad.write_text("exemptions: [unclosed", encoding="utf-8")
    assert load_exemptions(str(bad)) == []


def test_loader_normalises_and_skips_incomplete_entries(tmp_path):
    f = tmp_path / "ex.yaml"
    f.write_text(
        "exemptions:\n"
        "  - name: TV app\n"
        "    clients: [192.168.1.50]\n"
        "    domains: [OpenTrackr.org., stealth.si]\n"
        "  - name: no clients\n"
        "    domains: [example.com]\n",
        encoding="utf-8",
    )
    ex = load_exemptions(str(f))
    assert len(ex) == 1
    assert ex[0].domains == ["opentrackr.org", "stealth.si"]


def test_exemption_is_scoped_to_its_clients_and_domains():
    ex = [AlertExemption(name="TV app", clients=["192.168.1.50"], domains=["opentrackr.org"])]
    assert find_exemption(ex, "192.168.1.50", "tracker.opentrackr.org") is not None
    assert find_exemption(ex, "192.168.1.50", "opentrackr.org") is not None
    # Another device, a lookalike suffix, or another flagged domain on the same device still alert
    assert find_exemption(ex, "192.168.1.51", "tracker.opentrackr.org") is None
    assert find_exemption(ex, "192.168.1.50", "evilopentrackr.org") is None
    assert find_exemption(ex, "192.168.1.50", "coinhive.com") is None


def _entry(name, t, client="127.0.0.1"):
    return {"question": {"name": name}, "client": client, "time": t, "reason": "NotFilteredNotFound"}


@pytest.mark.asyncio
async def test_exempt_device_shield_alert_is_silenced_but_others_still_fire(tmp_path):
    dispatcher = MagicMock()
    dispatcher.send_mobile_alert = AsyncMock(return_value=True)
    heuristics = MagicMock()
    heuristics.record_query_and_check_burst.return_value = (False, 1)
    heuristics.evaluate_entropy.return_value = (False, 1.0, "")
    worker = IngestionWorker(
        Settings(), StorageEngine(str(tmp_path / "w.db")), heuristics, MagicMock(), dispatcher,
        ip_intel=MagicMock(total_entries=0),
        exemptions=[AlertExemption(name="TV app", clients=["127.0.0.1"], domains=["opentrackr.org"])],
    )
    match = MagicMock(spec=DeviceShieldMatch, shield_type="PUBLIC_VENUE_GUEST", description="venue")
    with patch("src.ingestion.evaluate_device_shield", return_value=match), \
         patch("src.ingestion.evaluate_dynamic_pricing_tracker", return_value=None), \
         patch("src.ingestion.evaluate_crypto_financial_threat", return_value=None):
        await worker._process_entries([_entry("tracker.opentrackr.org", "2026-12-13T15:00:00Z")])
        assert dispatcher.send_mobile_alert.await_count == 0
        await worker._process_entries([_entry("coinhive.com", "2026-12-13T15:01:00Z")])
    assert dispatcher.send_mobile_alert.await_count == 1
    assert dispatcher.send_mobile_alert.await_args.kwargs["domain"] == "coinhive.com"


def test_torrent_trackers_and_cryptominers_share_one_shield():
    # Why exemptions are per domain rather than per shield: silencing the whole shield for a
    # device would also silence its cryptomining alerts.
    assert evaluate_device_shield("tracker.opentrackr.org").shield_type == "PUBLIC_VENUE_GUEST"
    assert evaluate_device_shield("coinhive.com").shield_type == "PUBLIC_VENUE_GUEST"
