"""
Guarded allowlist: watch the domains you had to unblock for one app.

Security blocklists sometimes stop infrastructure a legitimate app needs (e.g. public blockchain
RPC nodes, blocked because malware such as EtherHiding fetches payloads from them). Unblocking
them for one device is fine as long as they are only used *with* that app. This monitor alerts
when a guarded domain is queried:

- by a device outside the rule's ``clients`` list, or
- with no recent query to the app's own ``context`` domains (no app session in progress).

It never blocks anything, so the app keeps working; the alert lets the user revoke the exception.
Rules live in a private YAML file (they name devices and the services the user relies on), e.g.::

    rules:
      - name: "DeFi lending app"
        domains: [polygon.drpc.org, gateway.tenderly.co]
        context: [app.example-defi.com, metamask.io]
        clients: [192.168.1.50]
        window_minutes: 15
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

logger = logging.getLogger("sentinel.guarded_allow")

UNEXPECTED_CLIENT = "UNEXPECTED_CLIENT"
NO_APP_SESSION = "NO_APP_SESSION"


def _matches(domain: str, patterns: List[str]) -> Optional[str]:
    for p in patterns:
        if domain == p or domain.endswith("." + p):
            return p
    return None


@dataclass
class GuardedRule:
    name: str
    domains: List[str]
    context: List[str] = field(default_factory=list)
    clients: List[str] = field(default_factory=list)
    window_minutes: float = 15.0

    @property
    def window_sec(self) -> float:
        return max(60.0, float(self.window_minutes) * 60.0)


@dataclass
class GuardedAlert:
    rule: str
    kind: str
    client_ip: str
    domain: str


def _clean_list(values) -> List[str]:
    return [str(v).strip().lower().strip(".") for v in (values or []) if str(v).strip()]


def load_rules(path: str) -> List[GuardedRule]:
    """Loads rules from YAML; a missing or malformed file means no rules (never a crash)."""
    p = Path(path)
    if not p.is_file():
        return []
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        logger.warning(f"Guarded allowlist {path} unreadable: {exc}")
        return []
    rules: List[GuardedRule] = []
    for raw in data.get("rules") or []:
        if not isinstance(raw, dict):
            continue
        domains = _clean_list(raw.get("domains"))
        if not domains:
            continue
        rules.append(GuardedRule(
            name=str(raw.get("name") or domains[0]),
            domains=domains,
            context=_clean_list(raw.get("context")),
            clients=[str(c).strip() for c in (raw.get("clients") or []) if str(c).strip()],
            window_minutes=float(raw.get("window_minutes") or 15.0),
        ))
    return rules


class GuardedAllowMonitor:
    def __init__(self, rules: List[GuardedRule], cooldown_sec: float = 6 * 3600):
        self.rules = rules
        self.cooldown_sec = cooldown_sec
        # (rule name, client) -> last timestamp of app activity (context query or in-session use)
        self._session: Dict[Tuple[str, str], float] = {}
        self._alerted: Dict[Tuple[str, str, str], float] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.rules)

    def observe(self, ts: float, client_ip: str, domain: str) -> Optional[GuardedAlert]:
        """Feed every query in chronological order; returns an alert when a guarded domain is misused."""
        domain = (domain or "").lower().strip(".")
        if not domain or not client_ip:
            return None
        for rule in self.rules:
            key = (rule.name, client_ip)
            if rule.context and _matches(domain, rule.context):
                self._session[key] = ts
                continue
            if not _matches(domain, rule.domains):
                continue
            if rule.clients and client_ip not in rule.clients:
                return self._alert(rule, UNEXPECTED_CLIENT, client_ip, domain, ts)
            last = self._session.get(key)
            if rule.context and (last is None or ts - last > rule.window_sec):
                return self._alert(rule, NO_APP_SESSION, client_ip, domain, ts)
            self._session[key] = ts  # in-session use keeps the session alive
        return None

    def _alert(self, rule: GuardedRule, kind: str, client_ip: str, domain: str, ts: float) -> Optional[GuardedAlert]:
        akey = (rule.name, client_ip, kind)
        if ts - self._alerted.get(akey, float("-inf")) < self.cooldown_sec:
            return None
        self._alerted[akey] = ts
        return GuardedAlert(rule=rule.name, kind=kind, client_ip=client_ip, domain=domain)
