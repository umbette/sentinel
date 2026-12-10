"""
Per-device privacy report and weekly digest.

Turns raw counters into what a person can act on: which device talks to trackers the most,
which devices contacted something new, which devices escape AdGuard entirely, and whether the
blocks Sentinel wrote are really enforced. Sent once a week instead of a push per event.
"""

import asyncio
import datetime
import logging
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from src.baseline import device_key_for

logger = logging.getLogger("sentinel.report")

DIGEST_CHECKPOINT = "last_weekly_digest"
_STATUS_LABEL = {"STABLE": "profilo stabile", "LEARNING": "in apprendimento", "DYNAMIC": "traffico vario"}


def build_report(storage, baseline=None, days: int = 7, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    since = now - datetime.timedelta(days=days)
    since_day = since.strftime("%Y-%m-%d")

    devices = storage.get_devices() if hasattr(storage, "get_devices") else []
    by_ip = {d.get("ip"): d for d in devices}
    overview: Dict[str, Any] = {}
    if baseline is not None:
        try:
            overview = baseline.overview()
        except Exception as exc:
            logger.debug(f"Baseline overview unavailable for report: {exc}")

    rows: List[Dict[str, Any]] = []
    total_queries = total_blocked = 0
    for row in storage.get_traffic_since(since_day):
        ip = row["client_ip"]
        total, blocked = int(row["total"] or 0), int(row["blocked"] or 0)
        total_queries += total
        total_blocked += blocked
        dev = by_ip.get(ip) or {}
        bl = overview.get(device_key_for(ip, dev)) if dev else overview.get(ip)
        rows.append({
            "ip": ip,
            "name": dev.get("hostname") or ip,
            "icon": dev.get("icon") or "🔌",
            "queries": total,
            "blocked": blocked,
            "blocked_pct": round(blocked * 100.0 / total, 1) if total else 0.0,
            "top_blocked": storage.get_top_blocked_since(since_day, ip, limit=3),
            "baseline": (bl or {}).get("status"),
        })

    name_of = {device_key_for(d.get("ip") or "", d): d.get("hostname") or d.get("ip") for d in devices}
    new_destinations = [
        {
            "device": name_of.get(ev["device_key"]) or ev["client_ip"],
            "domain": ev["domain"],
            "kind": ev["kind"],
            "when": datetime.datetime.fromtimestamp(ev["ts"], datetime.timezone.utc).isoformat(),
        }
        for ev in storage.get_baseline_events_since(since.timestamp())
    ]

    alerts = {}
    if hasattr(storage, "count_candidates_by_status"):
        alerts = storage.count_candidates_by_status(days) or {}

    latest_audit = storage.get_latest_audit() if hasattr(storage, "get_latest_audit") else None
    audit_report = (latest_audit or {}).get("report") or {}
    return {
        "generated_at": now.isoformat(),
        "days": days,
        "totals": {
            "queries": total_queries,
            "blocked": total_blocked,
            "blocked_pct": round(total_blocked * 100.0 / total_queries, 1) if total_queries else 0.0,
            "alerts_notified": int(alerts.get("NOTIFIED", 0)),
            "anomalies_dismissed": int(alerts.get("DISMISSED", 0)),
        },
        "devices": rows,
        "top_blocked": storage.get_top_blocked_since(since_day, limit=8),
        "new_destinations": new_destinations,
        "invisible_devices": (audit_report.get("dns_coverage") or {}).get("invisible") or [],
        "ineffective_rules": (audit_report.get("rules_audit") or {}).get("ineffective") or [],
        "health_score": (latest_audit or {}).get("health_score"),
    }


def render_digest(report: Dict[str, Any]) -> Dict[str, str]:
    """Short push text + full Markdown for the Home Assistant persistent notification."""
    t = report["totals"]
    talkers = sorted(report["devices"], key=lambda d: d["blocked"], reverse=True)[:5]
    problems = []
    if report["ineffective_rules"]:
        problems.append(f"{len(report['ineffective_rules'])} regole di blocco non applicate")
    if report["invisible_devices"]:
        problems.append(f"{len(report['invisible_devices'])} dispositivi fuori da AdGuard")
    if report["new_destinations"]:
        problems.append(f"{len(report['new_destinations'])} nuove destinazioni")

    message = (
        f"{t['queries']:,} query, {t['blocked']:,} bloccate ({t['blocked_pct']}%). "
        + (("Da guardare: " + ", ".join(problems) + ".") if problems else "Nessun cambiamento da segnalare.")
    ).replace(",", ".")

    md = [f"### 🛡️ Report privacy Sentinel — ultimi {report['days']} giorni", ""]
    md.append(
        f"* **Query DNS:** {t['queries']:,} · **bloccate:** {t['blocked']:,} ({t['blocked_pct']}%)".replace(",", ".")
    )
    md.append(f"* **Avvisi inviati:** {t['alerts_notified']} · **anomalie scartate dall'AI:** {t['anomalies_dismissed']}")
    if report.get("health_score") is not None:
        md.append(f"* **Ultimo audit:** {report['health_score']}/100")
    if talkers:
        md += ["", "**Chi tenta più contatti bloccati**", ""]
        for d in talkers:
            top = ", ".join(f"{b['apex']} ({b['count']})" for b in d["top_blocked"]) or "—"
            label = _STATUS_LABEL.get(d["baseline"] or "", "")
            md.append(
                f"* {d['icon']} **{d['name']}**: {d['blocked']:,}/{d['queries']:,} bloccate ({d['blocked_pct']}%)".replace(",", ".")
                + (f" · {label}" if label else "")
                + f" — {top}"
            )
    if report["new_destinations"]:
        md += ["", "**Prime connessioni di dispositivi a profilo stabile**", ""]
        for ev in report["new_destinations"][:10]:
            md.append(f"* {ev['device']} → `{ev['domain']}` ({ev['when'][:10]})")
    if report["invisible_devices"]:
        md += ["", "**👻 Dispositivi online che non usano AdGuard** (nessun blocco né avviso per loro)", ""]
        for h in report["invisible_devices"][:10]:
            md.append(f"* {h['name']} ({h['ip']})")
    if report["ineffective_rules"]:
        md += ["", "**🚨 Regole Sentinel non applicate da AdGuard**", ""]
        md += [f"* `{r}`" for r in report["ineffective_rules"][:10]]
    return {
        "title": "🛡️ Sentinel: report settimanale",
        "message": message,
        "markdown": "\n".join(md),
    }


class WeeklyDigestWorker:
    """Sends the privacy report once a week at the configured local day/hour."""

    def __init__(self, settings, storage, dispatcher, baseline=None, check_interval_sec: float = 300.0):
        self.settings = settings
        self.storage = storage
        self.dispatcher = dispatcher
        self.baseline = baseline
        self.check_interval_sec = check_interval_sec
        cfg = settings.report
        try:
            self.tz = ZoneInfo(cfg.timezone)
        except (ZoneInfoNotFoundError, ValueError):
            logger.warning(f"Unknown timezone {cfg.timezone!r} for the weekly digest; using UTC.")
            self.tz = datetime.timezone.utc

    def is_due(self, now: Optional[datetime.datetime] = None) -> bool:
        cfg = self.settings.report
        local = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(self.tz)
        if local.weekday() != cfg.weekday or local.hour < cfg.hour:
            return False
        return self.storage.get_checkpoint(DIGEST_CHECKPOINT) != local.strftime("%Y-%m-%d")

    async def send(self, now: Optional[datetime.datetime] = None) -> bool:
        report = build_report(self.storage, self.baseline, days=7, now=now)
        digest = render_digest(report)
        return await self.dispatcher.send_security_alert(
            title=digest["title"],
            message=digest["message"],
            markdown_message=digest["markdown"],
            tag="sentinel-weekly-digest",
            notification_id="sentinel_weekly_digest",
        )

    async def run_once(self, now: Optional[datetime.datetime] = None) -> bool:
        if not self.is_due(now):
            return False
        sent = await self.send(now)
        if sent:
            local = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(self.tz)
            self.storage.set_checkpoint(DIGEST_CHECKPOINT, local.strftime("%Y-%m-%d"))
            logger.info("Weekly privacy digest sent.")
        return sent

    async def run(self) -> None:
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error(f"Weekly digest failed: {exc}")
            await asyncio.sleep(self.check_interval_sec)
