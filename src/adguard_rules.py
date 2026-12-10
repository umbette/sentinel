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
import urllib.parse
from typing import Callable, Dict, List, Optional, Tuple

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


# ||host^  /  ||host^$client=IP  /  ||*^$client=IP  (the only shapes Sentinel writes)
_RULE_SHAPE_RE = re.compile(r"^\|\|(\*|[a-z0-9_.-]+)\^(?:\$client=([0-9a-fA-F:.]+))?$")
# Hostname used to probe a client-wide quarantine rule (reserved TLD: never resolves anywhere)
QUARANTINE_PROBE_HOST = "sentinel-probe.example"


def rule_probe(rule: str) -> Optional[Tuple[str, str]]:
    """(hostname, client) that a Sentinel rule must block, or None for shapes it cannot probe."""
    m = _RULE_SHAPE_RE.match(rule_core(rule).replace("||*$client=", "||*^$client="))
    if not m:
        return None
    host, client = m.group(1), m.group(2) or ""
    if host == "*":
        if not client:
            return None
        host = QUARANTINE_PROBE_HOST
    return host, client


def sentinel_rules(rules: List[str]) -> List[str]:
    """Rules written by Sentinel: each line following a ``! sentinel`` marker."""
    out: List[str] = []
    for i in range(1, len(rules)):
        line = rules[i].strip()
        if rules[i - 1].strip() == SENTINEL_MARKER and line and not line.startswith("!"):
            out.append(line)
    return out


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
        # When enabled, every injected rule is re-checked once AdGuard has reloaded its filters
        self.verify_after_inject = False
        self.ineffective_rules: List[str] = []
        self._verify_tasks: set = set()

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
        ok = await self._apply(lambda rules: add_rule(rules, core), f"+ {core}")
        if ok and self.verify_after_inject:
            task = asyncio.create_task(self.verify_settled(core), name="AdGuardRuleVerify")
            self._verify_tasks.add(task)
            task.add_done_callback(self._verify_tasks.discard)
        return ok

    async def verify_settled(self, rule: str, timeout_sec: float = 20.0, interval_sec: float = 1.0) -> Optional[bool]:
        """
        Polls ``verify`` until AdGuard enforces the rule: filters are recompiled asynchronously,
        typically 2-5 s after ``set_rules``. Logs loudly when a rule never becomes effective.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_sec
        result: Optional[bool] = None
        while True:
            result = await self.verify(rule)
            if result is not False or loop.time() >= deadline:
                break
            await asyncio.sleep(interval_sec)
        if result is False:
            # Written but not effective (e.g. overridden by an allowlist rule): never claim protection
            logger.error(f"AdGuard accepted rule '{rule}' but does NOT enforce it (overridden by an allowlist?).")
            if rule not in self.ineffective_rules:
                self.ineffective_rules.append(rule)
        elif result is True and rule in self.ineffective_rules:
            self.ineffective_rules.remove(rule)
        return result

    async def verify(self, rule: str) -> Optional[bool]:
        """
        Asks AdGuard whether the rule is actually enforced (``/control/filtering/check_host``).
        True = the probed host is filtered, False = it resolves, None = not probe-able / API error.
        """
        probe = rule_probe(rule)
        if probe is None:
            return None
        host, client = probe
        query = {"name": host}
        if client:
            query["client"] = client
        url = f"{self.settings.adguard.base_url}/control/filtering/check_host?{urllib.parse.urlencode(query)}"
        session, owned = await self._session()
        try:
            async with session.get(url, headers=self._headers(), timeout=aiohttp.ClientTimeout(total=5.0)) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json()
        except Exception as exc:
            logger.debug(f"check_host failed for {rule}: {exc}")
            return None
        finally:
            if owned:
                await session.close()
        reason = str(data.get("reason") or "")
        return reason.startswith("Filtered")

    async def verify_all(self) -> Dict[str, object]:
        """Verifies every Sentinel-owned rule; returns counts and the list of ineffective ones."""
        base_url = self.settings.adguard.base_url
        session, owned = await self._session()
        try:
            async with session.get(
                f"{base_url}/control/filtering/status", headers=self._headers(), timeout=aiohttp.ClientTimeout(total=5.0)
            ) as resp:
                if resp.status != 200:
                    return {"checked": 0, "enforced": 0, "ineffective": [], "error": f"HTTP {resp.status}"}
                data = await resp.json()
        except Exception as exc:
            return {"checked": 0, "enforced": 0, "ineffective": [], "error": str(exc)}
        finally:
            if owned:
                await session.close()
        checked = enforced = 0
        ineffective: List[str] = []
        for rule in sentinel_rules(list(data.get("user_rules") or [])):
            result = await self.verify(rule)
            if result is None:
                continue
            checked += 1
            if result:
                enforced += 1
            else:
                ineffective.append(rule)
        return {"checked": checked, "enforced": enforced, "ineffective": ineffective, "error": None}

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
