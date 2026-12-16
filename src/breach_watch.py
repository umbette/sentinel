"""
Breach watch: flag lookalikes of services that recently leaked your data.

After a data breach the stolen details (name, bookings, plate, dates) feed targeted phishing that
impersonates the breached service ("refund for the incident", "your booking was cancelled"). For
a while after each breach, Sentinel flags any domain that names the service but is not one of its
official domains, on every device. It only alerts (with a one-tap block); it never blocks by itself.

Services live in a private YAML file (they say which services you use), e.g.::

    services:
      - name: "Example Parking"
        since: 2026-12-14          # when the breach was disclosed
        days: 180                  # how long to watch (default 180)
        official: [example-parking.com, exampleclub.com]
        keywords: [exampleparking]

A keyword matches as a whole label part of the hostname (``exampleparking-refund.com``,
``login.exampleparking.net``), also through Unicode lookalike letters (punycode).
"""

import datetime
import logging
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import yaml

logger = logging.getLogger("sentinel.breach_watch")

DEFAULT_WATCH_DAYS = 180

_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "τ": "t", "ν": "v", "ι": "i",
})


@dataclass
class BreachedService:
    name: str
    since: datetime.date
    days: int = DEFAULT_WATCH_DAYS
    official: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)

    def active_on(self, day: datetime.date) -> bool:
        return self.since <= day <= self.since + datetime.timedelta(days=self.days)

    def is_official(self, host: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in self.official)


@dataclass
class BreachLookalike:
    service: str
    since: datetime.date
    domain: str
    keyword: str


def _clean_list(values) -> List[str]:
    return [str(v).strip().lower().strip(".") for v in (values or []) if str(v).strip()]


def _parse_date(value) -> Optional[datetime.date]:
    if isinstance(value, datetime.date):
        return value
    try:
        return datetime.date.fromisoformat(str(value).strip())
    except ValueError:
        return None


def load_services(path: str) -> List[BreachedService]:
    """Loads watched services from YAML; a missing or malformed file means none (never a crash)."""
    p = Path(path)
    if not p.is_file():
        return []
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        logger.warning(f"Breach watch {path} unreadable: {exc}")
        return []
    result: List[BreachedService] = []
    for raw in (data.get("services") if isinstance(data, dict) else None) or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        since = _parse_date(raw.get("since"))
        keywords = _clean_list(raw.get("keywords"))
        if not name or since is None or not keywords:
            logger.warning(f"Breach watch entry {name or raw!r} skipped: it needs name, since and keywords.")
            continue
        try:
            days = int(raw.get("days") or DEFAULT_WATCH_DAYS)
        except (TypeError, ValueError):
            days = DEFAULT_WATCH_DAYS
        result.append(BreachedService(name=name, since=since, days=max(1, days),
                                      official=_clean_list(raw.get("official")), keywords=keywords))
    return result


def _normalise(host: str) -> str:
    """Decodes punycode and folds accented / Cyrillic / Greek lookalike letters to ASCII."""
    if "xn--" in host:
        try:
            host = host.encode("ascii").decode("idna")
        except Exception:
            pass
    folded = "".join(c for c in unicodedata.normalize("NFKD", host) if not unicodedata.combining(c))
    return folded.lower().translate(_HOMOGLYPHS)


class BreachWatch:
    def __init__(self, services: Optional[List[BreachedService]] = None):
        self.services = services or []
        self._patterns = {
            id(s): [(kw, re.compile(rf"(^|[-_0-9.]){re.escape(kw)}([-_0-9.]|$)")) for kw in s.keywords]
            for s in self.services
        }

    def active(self, today: Optional[datetime.date] = None) -> List[BreachedService]:
        day = today or datetime.date.today()
        return [s for s in self.services if s.active_on(day)]

    def check(self, hostname: str, today: Optional[datetime.date] = None) -> Optional[BreachLookalike]:
        host = (hostname or "").lower().strip().strip(".")
        if not host or not self.services:
            return None
        normalised = _normalise(host)
        for s in self.active(today):
            if s.is_official(host):
                continue
            for kw, pattern in self._patterns[id(s)]:
                if pattern.search(normalised):
                    return BreachLookalike(service=s.name, since=s.since, domain=host, keyword=kw)
        return None
