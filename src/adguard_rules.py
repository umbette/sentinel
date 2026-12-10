"""
AdGuard Home user-rule management shared by every Sentinel component.

AdGuard Home does NOT support inline comments on adblock-style rules: a rule such as
``||evil.com^ # sentinel`` is parsed as a literal pattern that never matches, so the
block is silently ineffective. Sentinel-owned rules are therefore written plain and
tagged by a ``! sentinel`` comment line placed immediately before them.

All read-modify-write cycles go through a single lock so the dashboard, the mobile
action handler and the ingestion worker can never overwrite each other's changes.
"""

import asyncio
import base64
import ipaddress
import logging
import re
from typing import Callable, List, Optional, Tuple

import aiohttp

logger = logging.getLogger("sentinel.adguard_rules")

SENTINEL_MARKER = "! sentinel"
_LEGACY_INLINE_TAGS = ("# sentinel", "# ai-hunter")

# Hostname labels: letters, digits, hyphen, underscore (SRV/DMARC style); 1-63 chars each.
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def is_valid_hostname(domain: str) -> bool:
    """Strict DNS hostname check: safe to embed in an AdGuard rule (no modifiers, spaces or separators)."""
    d = (domain or "").strip().lower().rstrip(".")
    if not d or len(d) > 253 or "." not in d:
        return False
    return all(_LABEL_RE.match(label) for label in d.split("."))


def is_valid_client_ip(raw: str) -> bool:
    try:
        ipaddress.ip_address((raw or "").strip())
        return True
    except ValueError:
        return False


def quarantine_rule(client_ip: str) -> str:
    """Blocks every DNS query of a client (documented AdGuard syntax: ``||*^$client=...``)."""
    return f"||*^$client={client_ip}"


def rule_core(line: str) -> str:
    """Returns the effective rule text, stripping a legacy inline Sentinel tag if present."""
    text = (line or "").strip()
    for tag in _LEGACY_INLINE_TAGS:
        if text.endswith(tag):
            return text[: -len(tag)].strip()
    return text


def _is_legacy_tagged(line: str) -> bool:
    text = (line or "").strip()
    return any(text.endswith(tag) for tag in _LEGACY_INLINE_TAGS)


def _equivalent_cores(rule: str) -> set:
    """Treats the historical ``||*$client=`` quarantine form as equivalent to ``||*^$client=``."""
    core = rule_core(rule)
    out = {core}
    if core.startswith("||*$client="):
        out.add("||*^$client=" + core[len("||*$client="):])
    elif core.startswith("||*^$client="):
        out.add("||*$client=" + core[len("||*^$client="):])
    return out


def migrate_legacy_rules(rules: List[str]) -> Tuple[List[str], int]:
    """
    Rewrites ineffective ``<rule> # sentinel`` lines into a ``! sentinel`` marker followed by the
    plain rule. Legacy ``||*$client=`` quarantine rules are upgraded to ``||*^$client=``.
    """
    out: List[str] = []
    migrated = 0
    for line in rules:
        if _is_legacy_tagged(line):
            core = rule_core(line)
            if core.startswith("||*$client="):
                core = "||*^$client=" + core[len("||*$client="):]
            if not (out and out[-1].strip() == SENTINEL_MARKER):
                out.append(SENTINEL_MARKER)
            out.append(core)
            migrated += 1
        else:
            out.append(line)
    return out, migrated


def add_rule(rules: List[str], rule: str) -> Tuple[List[str], bool]:
    """Appends a Sentinel-tagged rule unless an equivalent rule is already present."""
    wanted = _equivalent_cores(rule)
    if any(rule_core(r) in wanted for r in rules):
        return list(rules), False
    return list(rules) + [SENTINEL_MARKER, rule_core(rule)], True


def remove_rule(rules: List[str], rule: str) -> Tuple[List[str], bool]:
    """Removes every occurrence of a rule (legacy forms included) together with its Sentinel marker."""
    wanted = _equivalent_cores(rule)
    out: List[str] = []
    changed = False
    for line in rules:
        if rule_core(line) in wanted:
            changed = True
            if out and out[-1].strip() == SENTINEL_MARKER:
                out.pop()
            continue
        out.append(line)
    return out, changed


class AdGuardRuleManager:
    """Serialized read-modify-write access to AdGuard Home ``user_rules``."""

    def __init__(self, settings, session_factory: Optional[Callable] = None):
        self.settings = settings
        self._session_factory = session_factory
        self._lock = asyncio.Lock()

    def _headers(self) -> dict:
        creds = f"{self.settings.adguard.username}:{self.settings.adguard.password}".encode("utf-8")
        return {"Authorization": f"Basic {base64.b64encode(creds).decode('ascii')}"}

    async def _session(self) -> Tuple[aiohttp.ClientSession, bool]:
        if self._session_factory is not None:
            return await self._session_factory(), False
        return aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5.0)), True

    async def _apply(self, mutate: Callable[[List[str]], Tuple[List[str], bool]], label: str) -> bool:
        base_url = self.settings.adguard.base_url
        headers = self._headers()
        timeout = aiohttp.ClientTimeout(total=5.0)
        async with self._lock:
            session, owned = await self._session()
            try:
                async with session.get(f"{base_url}/control/filtering/status", headers=headers, timeout=timeout) as resp:
                    if resp.status != 200:
                        logger.error(f"Failed to fetch AdGuard rules: HTTP {resp.status}")
                        return False
                    data = await resp.json()
                current = list(data.get("user_rules") or [])
                updated, changed = mutate(current)
                if not changed:
                    return True
                async with session.post(
                    f"{base_url}/control/filtering/set_rules",
                    headers=headers,
                    json={"rules": updated},
                    timeout=timeout,
                ) as resp:
                    if resp.status in (200, 204):
                        logger.info(f"AdGuard user rules updated: {label}")
                        return True
                    text = await resp.text()
                    logger.error(f"Failed to post rules to AdGuard Home: HTTP {resp.status} - {text[:200]}")
                    return False
            except Exception as exc:
                logger.error(f"Error during AdGuard rule update ({label}): {exc}")
                return False
            finally:
                if owned:
                    await session.close()

    async def inject(self, rule: str) -> bool:
        core = rule_core(rule)
        return await self._apply(lambda rules: add_rule(rules, core), f"+ {core}")

    async def remove(self, rule: str) -> bool:
        core = rule_core(rule)
        return await self._apply(lambda rules: remove_rule(rules, core), f"- {core}")

    async def migrate_legacy(self) -> bool:
        def _mutate(rules: List[str]) -> Tuple[List[str], bool]:
            updated, count = migrate_legacy_rules(rules)
            if count:
                logger.warning(
                    f"Repairing {count} ineffective Sentinel rule(s) written with an inline '# sentinel' comment."
                )
            return updated, count > 0

        return await self._apply(_mutate, "migrated legacy inline-tagged rules")
