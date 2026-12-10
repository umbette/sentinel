#!/usr/bin/env python3
"""
Offline evaluation of the per-device baseline on real AdGuard history (read-only).

Learns from the querylog up to ``--replay-days`` ago, then replays the most recent days and
prints, per device, the profile status and every event the baseline would have raised.
Nothing is written to AdGuard or to Sentinel's database (profiles live in a temp SQLite file).

    PYTHONPATH=. python scripts/evaluate_baseline.py --db data/hunter_decisions.db --replay-days 7
"""

import argparse
import asyncio
import os
import sqlite3
import sys
import tempfile
import time
import urllib.parse

import aiohttp

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.adguard_rules import AdGuardRuleManager, is_valid_hostname  # noqa: E402
from src.baseline import GENERAL_PURPOSE_CATEGORIES, DeviceBaseline, device_key_for  # noqa: E402
from src.device_resolver import DeviceResolver  # noqa: E402
from src.config import Settings  # noqa: E402
from src.heuristics import HeuristicsEngine  # noqa: E402
from src.ingestion import is_lan_client, parse_querylog_time  # noqa: E402
from src.storage import StorageEngine  # noqa: E402


def read_devices(db_path: str):
    """Reads the device inventory through a read-only connection (no copy of the live WAL database)."""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT ip, mac, hostname, category FROM network_devices")]
    finally:
        conn.close()


async def fetch_history(session, settings, headers, ip, heuristics, max_pages):
    rows, older = [], ""
    for _ in range(max_pages):
        url = f"{settings.adguard.base_url}/control/querylog?limit=1000&search={urllib.parse.quote(ip)}"
        if older:
            url += f"&older_than={urllib.parse.quote(older, safe=':')}"
        async with session.get(url, headers=headers) as resp:
            resp.raise_for_status()
            data = await resp.json()
        page = data.get("data") or []
        for e in page:
            if e.get("client") != ip or e.get("reason") != "NotFilteredNotFound":
                continue
            name = ((e.get("question") or {}).get("name") or "").lower().strip(".")
            t = parse_querylog_time(e.get("time"))
            if not name or t is None or not is_valid_hostname(name):
                continue
            apex = heuristics.get_public_apex(name)
            if apex:
                rows.append((t.timestamp(), apex, name))
        oldest = data.get("oldest") or ""
        if not oldest or oldest == older:  # short pages are normal: only the cursor marks the end
            break
        older = oldest
    return sorted(rows)


async def evaluate(args) -> int:
    settings = Settings.load(args.config)
    heuristics = HeuristicsEngine(trusted_domains=set(settings.heuristics.trusted_domains))
    headers = AdGuardRuleManager(settings)._headers()
    devices = [d for d in read_devices(args.db) if is_lan_client(d.get("ip") or "")]
    resolver = DeviceResolver(settings)
    split = time.time() - args.replay_days * 86400

    with tempfile.TemporaryDirectory() as tmp:
        storage = StorageEngine(os.path.join(tmp, "eval.db"))
        bl = DeviceBaseline(
            storage,
            learning_days=settings.baseline.learning_days,
            max_profile_size=settings.baseline.max_profile_size,
            max_alerts_per_day=settings.baseline.max_alerts_per_day,
        )
        bl.bootstrapping = True
        replay = {}
        async with aiohttp.ClientSession() as session:
            for dev in devices:
                key = device_key_for(dev["ip"], dev)
                rows = await fetch_history(session, settings, headers, dev["ip"], heuristics, args.max_pages)
                for ts, apex, _ in rows:
                    if ts < split:
                        bl.learn(key, apex, ts)
                replay[key] = (dev.get("hostname") or dev["ip"], [r for r in rows if r[0] >= split])
        bl.finalize(now=split)
        for dev in devices:  # same rule as the daemon: phones, tablets, computers are never profiled
            category = dev.get("category") or ""
            if category in GENERAL_PURPOSE_CATEGORIES or resolver.categorize_device(dev.get("hostname") or "")[1] in GENERAL_PURPOSE_CATEGORIES:
                bl.exclude(device_key_for(dev["ip"], dev))

        total = 0
        for key, (name, rows) in replay.items():
            events = []
            for ts, apex, domain in rows:
                ev = bl.observe(key, apex, now=ts)
                if ev and not heuristics.is_known_benign(apex):
                    events.append((time.strftime("%Y-%m-%d", time.gmtime(ts)), ev.kind, domain))
            summary = bl.summary(key)
            total += len(events)
            print(f"{name[:36]:36} {summary['status']:9} destinazioni={summary['domains']:4} "
                  f"query_replay={len(rows):7} eventi={len(events)}")
            for day, kind, domain in events[:10]:
                print(f"    {day} {kind:16} {domain}")
        print(f"\nEventi totali in {args.replay_days} giorni: {total}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=os.getenv("SENTINEL_CONFIG", "config.yaml"))
    parser.add_argument("--db", default="data/hunter_decisions.db")
    parser.add_argument("--replay-days", type=float, default=7.0)
    parser.add_argument("--max-pages", type=int, default=40)
    return asyncio.run(evaluate(parser.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
