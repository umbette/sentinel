"""
Alert exemptions: silence device-shield alerts that one device triggers on purpose.

Some shields flag traffic that is a problem on most devices but expected on one (e.g. a TV
running a torrent streaming app contacts BitTorrent trackers). An exemption names the devices
and the domains to stay quiet about; every other device, and every other domain on the exempt
device, still alerts. Exemptions only silence alerts: they never block or unblock anything.

They live in a private YAML file (they name devices and the apps the user runs), e.g.::

    exemptions:
      - name: "Torrent streaming app on the living-room TV"
        clients: [192.168.1.50]
        domains: [opentrackr.org, stealth.si, torrent.eu.org]

A domain also covers its subdomains (``opentrackr.org`` matches ``tracker.opentrackr.org``).
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import yaml

logger = logging.getLogger("sentinel.alert_exemptions")


@dataclass
class AlertExemption:
    name: str
    clients: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)

    def covers(self, client_ip: str, domain: str) -> bool:
        if client_ip not in self.clients:
            return False
        return any(domain == d or domain.endswith("." + d) for d in self.domains)


def _clean_list(values, lower: bool = True) -> List[str]:
    out = []
    for v in values or []:
        s = str(v).strip()
        if s:
            out.append(s.lower().strip(".") if lower else s)
    return out


def load_exemptions(path: str) -> List[AlertExemption]:
    """Loads exemptions from YAML; a missing or malformed file means none (never a crash)."""
    p = Path(path)
    if not p.is_file():
        return []
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        logger.warning(f"Alert exemptions {path} unreadable: {exc}")
        return []
    result: List[AlertExemption] = []
    for raw in (data.get("exemptions") if isinstance(data, dict) else None) or []:
        if not isinstance(raw, dict):
            continue
        clients = _clean_list(raw.get("clients"), lower=False)
        domains = _clean_list(raw.get("domains"))
        if not clients or not domains:
            logger.warning(f"Alert exemption {raw.get('name')!r} skipped: it needs clients and domains.")
            continue
        result.append(AlertExemption(name=str(raw.get("name") or "unnamed"), clients=clients, domains=domains))
    return result


def find_exemption(exemptions: List[AlertExemption], client_ip: str, domain: str) -> Optional[AlertExemption]:
    domain = (domain or "").lower().strip(".")
    for ex in exemptions:
        if ex.covers(client_ip, domain):
            return ex
    return None
