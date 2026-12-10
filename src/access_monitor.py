"""
Sentinel Access Log & Intrusion Detection Agent
===============================================
Continuously inspects host and service access logs (SSH/PAM auth.log, Fail2ban,
Home Assistant auth failures, and UFW firewall blocks) via incremental,
logrotate-safe tailing to detect brute-force attacks, unauthorized logins,
and port scans with strict noise suppression and deduplicated alerts.
"""

import asyncio
import datetime
import ipaddress
import json
import logging
import os
import re
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from src.config import Settings
from src.storage import StorageEngine

logger = logging.getLogger("sentinel.access_monitor")

MAX_READ_CHUNK_BYTES = 512 * 1024
INITIAL_TAIL_BYTES = 65536
MAX_TRACKED_IPS = 5000
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

# Auth.log patterns (handles OpenSSH + PAM + sudo)
_RE_SSH_FAILED = re.compile(
    r"Failed (?:password|publickey|none) for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)"
)
_RE_SSH_INVALID_USER = re.compile(
    r"Invalid user (\S+) from ([0-9a-fA-F:.]+)"
)
_RE_SSH_TOO_MANY = re.compile(
    r"Disconnecting authenticating user (\S+) ([0-9a-fA-F:.]+) port \d+: Too many authentication failures"
)
_RE_SSH_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from ([0-9a-fA-F:.]+)"
)
_RE_PAM_AUTH_FAIL = re.compile(
    r"pam_unix\([^)]+:auth\): authentication failure;.*?(?:rhost=([0-9a-fA-F:.]*))?.*?(?:user=(\S+))?"
)
_RE_SUDO_FAIL = re.compile(
    r"sudo:\s+(\S+)\s*:.*?(?:user NOT in sudoers|authentication failure|incorrect password attempts)"
)

# Fail2ban patterns
_RE_F2B_BAN = re.compile(r"\[([^\]]+)\]\s+Ban\s+([0-9a-fA-F:.]+)")
_RE_F2B_FOUND = re.compile(r"\[([^\]]+)\]\s+Found\s+([0-9a-fA-F:.]+)")

# Home Assistant log patterns
_RE_HA_AUTH_FAIL = re.compile(
    r"Login attempt or request with invalid authentication from .*?\(([0-9a-fA-F:.]+)\)"
)

# UFW firewall log pattern
_RE_UFW_BLOCK = re.compile(
    r"\[UFW BLOCK\].*?SRC=([^\s]+)\s+DST=([^\s]+).*?PROTO=([^\s]+)(?:.*?DPT=(\d+))?"
)

_HTTP_PROBE_TOKENS = (
    "/.env",
    "/.git/",
    "/wp-login.php",
    "/wp-admin",
    "/phpmyadmin",
    "/actuator",
    "../",
    "/etc/passwd",
)

_SENSITIVE_AUTH_PATHS = (
    "/identity/connect/token",
    "/auth/login_flow",
    "/api/auth",
    "/control/login",
)


_ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d+))?\s?(Z|[+-]\d{2}:?\d{2})?"
)
_SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2})")
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
)}


def parse_log_timestamp(line: str, now: Optional[float] = None) -> Optional[float]:
    """
    Extracts the event time (epoch seconds) from a log line: ISO-8601 (rsyslog high precision,
    Home Assistant, Fail2ban) or classic syslog ``Mon DD HH:MM:SS``. Naive times are local time.
    Returns None when the line carries no recognizable timestamp.
    """
    text = (line or "").lstrip()
    m = _ISO_TS_RE.match(text)
    if m:
        date_s, time_s, frac, tz = m.groups()
        iso = f"{date_s}T{time_s}"
        if frac:
            iso += "." + frac[:6]
        if tz:
            iso += "+00:00" if tz == "Z" else (tz if ":" in tz else f"{tz[:3]}:{tz[3:]}")
        try:
            return datetime.datetime.fromisoformat(iso).timestamp()
        except ValueError:
            return None
    m = _SYSLOG_TS_RE.match(text)
    if m and m.group(1) in _MONTHS:
        ref = datetime.datetime.fromtimestamp(now if now is not None else time.time())
        try:
            hh, mm, ss = (int(x) for x in m.group(3).split(":"))
            dt = ref.replace(month=_MONTHS[m.group(1)], day=int(m.group(2)), hour=hh, minute=mm, second=ss, microsecond=0)
        except ValueError:
            return None
        if dt > ref + datetime.timedelta(days=1):  # December lines read in January
            dt = dt.replace(year=dt.year - 1)
        return dt.timestamp()
    return None


def _event_time(line: str, now: float) -> float:
    """Event time used for sliding windows: the log's own timestamp, never in the future, else ``now``.

    Using the read time instead would make a backlog (e.g. hours of sparse failures read after a
    restart or a slow poll) look like a burst inside a single window and trigger false alerts.
    """
    ts = parse_log_timestamp(line, now)
    if ts is None or ts > now + 300:
        return now
    return ts


def is_external_ip(raw_ip: str) -> bool:
    """Returns True if raw_ip is a routable global Internet IP (excludes RFC1918, loopback, CGNAT, link-local)."""
    try:
        addr = ipaddress.ip_address((raw_ip or "").strip())
    except ValueError:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return False
    if addr.version == 4 and addr in CGNAT_NET:
        return False
    return True


def is_multicast_or_noise_traffic(src_ip: str, dst_ip: str, proto: str) -> bool:
    """Filters harmless LAN broadcast/multicast/IGMP noise in UFW logs."""
    if proto == "2":
        return True
    for candidate in (src_ip, dst_ip):
        c = (candidate or "").strip()
        if not c or c in ("0.0.0.0", "255.255.255.255", "::"):
            return True
        try:
            addr = ipaddress.ip_address(c)
            if addr.is_multicast or addr.is_link_local or addr.is_unspecified:
                return True
        except ValueError:
            return True
    return False


class AccessLogAgent:
    """
    Monitors host authentication, Fail2ban, Home Assistant, and UFW logs
    to detect brute-force attacks, unauthorized access, and port scans.
    """

    def __init__(
        self,
        settings: Settings,
        storage: StorageEngine,
        dispatcher: Any,
    ):
        self.settings = settings
        self.storage = storage
        self.dispatcher = dispatcher
        self._running = False
        self._offsets: Dict[str, Tuple[int, int]] = {}
        self._ssh_failures: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        self._ha_failures: Dict[str, List[float]] = defaultdict(list)
        self._ufw_hits: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self._http_auth_failures: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        self._http_scan_hits: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        self.scans_count = 0
        self.last_scan_at: Optional[str] = None
        self.events_detected = 0

    def _get_log_sources(self) -> Dict[str, str]:
        cfg = self.settings.access_monitor
        return {
            "auth": cfg.auth_log_path,
            "fail2ban": cfg.fail2ban_log_path,
            "ufw": cfg.ufw_log_path,
            "home_assistant": cfg.ha_log_path,
            "caddy": cfg.caddy_log_path,
        }

    def get_status(self) -> Dict[str, Any]:
        """Returns live health and visibility status of monitored access logs."""
        sources_status = {}
        for name, path in self._get_log_sources().items():
            exists = bool(path) and os.path.isfile(path)
            readable = bool(exists and os.access(path, os.R_OK))
            sources_status[name] = {
                "path": path,
                "exists": exists,
                "readable": readable,
            }
        return {
            "enabled": bool(self.settings.access_monitor.enabled),
            "poll_interval_sec": int(self.settings.access_monitor.poll_interval_sec),
            "scans_count": self.scans_count,
            "last_scan_at": self.last_scan_at,
            "events_detected": self.events_detected,
            "sources": sources_status,
        }

    def _load_offset(self, source_key: str) -> Optional[Tuple[int, int]]:
        if source_key in self._offsets:
            return self._offsets[source_key]
        raw = self.storage.get_checkpoint(f"access_offset:{source_key}")
        if raw and ":" in raw:
            try:
                ino_s, off_s = raw.split(":", 1)
                parsed = (int(ino_s), int(off_s))
                self._offsets[source_key] = parsed
                return parsed
            except ValueError:
                return None
        return None

    def _save_offset(self, source_key: str, inode: int, offset: int) -> None:
        self._offsets[source_key] = (inode, offset)
        self.storage.set_checkpoint(f"access_offset:{source_key}", f"{inode}:{offset}")

    def _read_new_lines(self, source_key: str, file_path: str) -> List[str]:
        """Incrementally reads complete new lines from a log file, handling rotation safely."""
        if not file_path or not os.path.isfile(file_path):
            return []
        try:
            st = os.stat(file_path)
        except OSError:
            return []

        inode = int(st.st_ino)
        size = int(st.st_size)
        saved = self._load_offset(source_key)

        skip_partial_first = False
        if saved is None:
            offset = max(0, size - INITIAL_TAIL_BYTES)
            skip_partial_first = offset > 0
        else:
            saved_ino, saved_off = saved
            if saved_ino != inode or size < saved_off:
                offset = 0
            else:
                offset = saved_off

        if size <= offset:
            if saved is None:
                self._save_offset(source_key, inode, offset)
            return []

        try:
            with open(file_path, "rb") as fh:
                fh.seek(offset)
                chunk = fh.read(MAX_READ_CHUNK_BYTES)
        except OSError as exc:
            logger.debug(f"Could not read access log {file_path}: {exc}")
            return []

        if not chunk:
            return []

        last_nl = chunk.rfind(b"\n")
        if last_nl == -1:
            # No complete newline yet; only advance if chunk filled buffer (giant single line)
            if len(chunk) < MAX_READ_CHUNK_BYTES:
                return []
            consumed = len(chunk)
        else:
            consumed = last_nl + 1
            chunk = chunk[:consumed]

        new_offset = offset + consumed
        self._save_offset(source_key, inode, new_offset)

        text = chunk.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if skip_partial_first and lines:
            lines = lines[1:]
        return lines

    def _prune_window(self, now: float) -> None:
        cutoff = now - float(self.settings.access_monitor.window_sec)
        for store in (
            self._ssh_failures,
            self._ha_failures,
            self._ufw_hits,
            self._http_auth_failures,
            self._http_scan_hits,
        ):
            stale = []
            for key, items in store.items():
                if not items:
                    stale.append(key)
                    continue
                if isinstance(items[0], tuple):
                    kept = [it for it in items if it[0] >= cutoff]
                else:
                    kept = [ts for ts in items if ts >= cutoff]
                if kept:
                    store[key] = kept
                else:
                    stale.append(key)
            for key in stale:
                del store[key]

            while len(store) > MAX_TRACKED_IPS:
                oldest = next(iter(store))
                del store[oldest]

    async def _emit_incident(
        self,
        source_log: str,
        event_type: str,
        severity: str,
        source_ip: str,
        summary: str,
        target_user: str = "",
        target_service: str = "",
        attempts_count: int = 1,
    ) -> bool:
        cooldown_key = f"access:{event_type}:{source_ip}"
        if self.storage.is_in_cooldown(cooldown_key, "GLOBAL"):
            return False

        cooldown_sec = int(self.settings.access_monitor.alert_cooldown_sec)
        self.events_detected += 1
        self.storage.record_access_event(
            source_log=source_log,
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            target_user=target_user,
            target_service=target_service,
            attempts_count=attempts_count,
            summary=summary,
            status="NOTIFIED",
        )
        logger.warning(
            f"🚨 ACCESS SECURITY EVENT [{severity}] {event_type}: "
            f"ip={source_ip} service={target_service} attempts={attempts_count} — {summary}"
        )

        safe_ip = source_ip.replace(".", "_").replace(":", "_")
        notif_id = f"sentinel_access_{event_type.lower()}_{safe_ip}"
        tag = f"sentinel-access-{event_type.lower()}-{safe_ip}"
        title = f"🚨 Sentinel Access: {event_type} ({source_ip})"
        user_line = f"\n• Utente/Target: {target_user}" if target_user else ""
        msg = (
            f"{summary}\n\n"
            f"• Origine: {source_ip}\n"
            f"• Servizio: {target_service or source_log}\n"
            f"• Tentativi: {attempts_count}{user_line}"
        )
        md = (
            f"### 🚨 Allarme Registro Accessi (`{event_type}`)\n\n"
            f"**Dettaglio:** {summary}\n\n"
            f"* **Severità:** `{severity}`\n"
            f"* **IP Sorgente:** `{source_ip}` ({'Esterno' if is_external_ip(source_ip) else 'LAN/Interno'})\n"
            f"* **Servizio / Log:** `{target_service or source_log}`\n"
            f"* **Tentativi rilevati:** `{attempts_count}`\n"
            + (f"* **Utente target:** `{target_user}`\n" if target_user else "")
        )
        actions = [
            {
                "action": f"IGNORA_ACCESS::{event_type}::{source_ip}",
                "title": "Ignora IP (30 giorni)",
            }
        ]
        if not is_external_ip(source_ip) and source_ip not in ("127.0.0.1", "::1", "local"):
            actions.insert(
                0,
                {
                    "action": f"QUARANTENA_DEVICE::{source_ip}",
                    "title": f"⛔ Isola {source_ip}",
                },
            )

        await self.dispatcher.send_security_alert(
            title=title,
            message=msg,
            markdown_message=md,
            tag=tag,
            notification_id=notif_id,
            actions=actions,
        )
        self.storage.set_cooldown(
            cooldown_key,
            "GLOBAL",
            duration_seconds=cooldown_sec,
            reason=event_type,
        )
        return True

    async def _process_auth_lines(self, lines: List[str], now: float) -> int:
        alerts = 0
        cfg = self.settings.access_monitor
        for line in lines:
            if "CRON[" in line:
                continue

            ts = _event_time(line, now)
            m_fail = _RE_SSH_FAILED.search(line) or _RE_SSH_INVALID_USER.search(line) or _RE_SSH_TOO_MANY.search(line)
            if m_fail:
                user, ip = m_fail.group(1), m_fail.group(2)
                self._ssh_failures[ip].append((ts, user))
                recent = [it for it in self._ssh_failures[ip] if ts - cfg.window_sec <= it[0] <= ts]
                self._ssh_failures[ip] = recent
                if len(recent) >= cfg.ssh_fail_threshold:
                    users = ", ".join(sorted({u for _, u in recent})[:4])
                    sev = "CRITICAL" if is_external_ip(ip) else "WARNING"
                    if await self._emit_incident(
                        source_log="auth.log",
                        event_type="SSH_BRUTE_FORCE",
                        severity=sev,
                        source_ip=ip,
                        target_user=users,
                        target_service="sshd",
                        attempts_count=len(recent),
                        summary=f"Rilevati {len(recent)} tentativi di accesso SSH falliti da {ip} in {cfg.window_sec // 60} minuti.",
                    ):
                        alerts += 1
                continue

            m_acc = _RE_SSH_ACCEPTED.search(line)
            if m_acc and cfg.alert_on_external_ssh_success:
                user, ip = m_acc.group(1), m_acc.group(2)
                if is_external_ip(ip):
                    if await self._emit_incident(
                        source_log="auth.log",
                        event_type="EXTERNAL_SSH_LOGIN",
                        severity="CRITICAL",
                        source_ip=ip,
                        target_user=user,
                        target_service="sshd",
                        attempts_count=1,
                        summary=f"Accesso SSH riuscito da IP esterno {ip} sull'utente '{user}'.",
                    ):
                        alerts += 1
                continue

            m_sudo = _RE_SUDO_FAIL.search(line)
            if m_sudo:
                user = m_sudo.group(1)
                if await self._emit_incident(
                    source_log="auth.log",
                    event_type="SUDO_AUTH_FAILURE",
                    severity="WARNING",
                    source_ip="127.0.0.1",
                    target_user=user,
                    target_service="sudo",
                    attempts_count=1,
                    summary=f"Tentativo sudo non autorizzato o password errata per l'utente '{user}'.",
                ):
                    alerts += 1
                continue

            m_pam = _RE_PAM_AUTH_FAIL.search(line)
            if m_pam and "sshd" not in line and "sudo" not in line:
                ip = (m_pam.group(1) or "").strip() or "127.0.0.1"
                user = (m_pam.group(2) or "").strip()
                self._ssh_failures[ip].append((ts, user or "pam"))
                recent = [it for it in self._ssh_failures[ip] if ts - cfg.window_sec <= it[0] <= ts]
                self._ssh_failures[ip] = recent
                if len(recent) >= cfg.ssh_fail_threshold:
                    if await self._emit_incident(
                        source_log="auth.log",
                        event_type="PAM_AUTH_BRUTE_FORCE",
                        severity="WARNING",
                        source_ip=ip,
                        target_user=user,
                        target_service="pam",
                        attempts_count=len(recent),
                        summary=f"Rilevati {len(recent)} errori di autenticazione PAM da {ip}.",
                    ):
                        alerts += 1
        return alerts

    async def _process_fail2ban_lines(self, lines: List[str], now: float) -> int:
        alerts = 0
        for line in lines:
            m_ban = _RE_F2B_BAN.search(line)
            if m_ban:
                jail, ip = m_ban.group(1), m_ban.group(2)
                sev = "CRITICAL" if is_external_ip(ip) else "WARNING"
                if await self._emit_incident(
                    source_log="fail2ban.log",
                    event_type="FAIL2BAN_BAN",
                    severity=sev,
                    source_ip=ip,
                    target_service=f"fail2ban:{jail}",
                    attempts_count=1,
                    summary=f"Fail2ban ha bannato l'IP {ip} nella jail '{jail}' dopo ripetuti tentativi falliti.",
                ):
                    alerts += 1
        return alerts

    async def _process_ha_lines(self, lines: List[str], now: float) -> int:
        alerts = 0
        cfg = self.settings.access_monitor
        for line in lines:
            m_ha = _RE_HA_AUTH_FAIL.search(line)
            if not m_ha:
                continue
            ip = m_ha.group(1)
            ev_ts = _event_time(line, now)
            self._ha_failures[ip].append(ev_ts)
            recent = [ts for ts in self._ha_failures[ip] if ev_ts - cfg.window_sec <= ts <= ev_ts]
            self._ha_failures[ip] = recent
            if len(recent) >= cfg.ha_fail_threshold:
                sev = "CRITICAL" if is_external_ip(ip) else "WARNING"
                if await self._emit_incident(
                    source_log="home-assistant.log",
                    event_type="HA_LOGIN_ATTACK",
                    severity=sev,
                    source_ip=ip,
                    target_service="homeassistant",
                    attempts_count=len(recent),
                    summary=f"Rilevati {len(recent)} tentativi di login falliti su Home Assistant da {ip}.",
                ):
                    alerts += 1
        return alerts

    async def _process_ufw_lines(self, lines: List[str], now: float) -> int:
        alerts = 0
        cfg = self.settings.access_monitor
        for line in lines:
            m_ufw = _RE_UFW_BLOCK.search(line)
            if not m_ufw:
                continue
            src_ip, dst_ip, proto, dpt_s = m_ufw.groups()
            if is_multicast_or_noise_traffic(src_ip, dst_ip, proto):
                continue
            dpt = int(dpt_s) if dpt_s else 0
            ev_ts = _event_time(line, now)
            self._ufw_hits[src_ip].append((ev_ts, dpt))
            recent = [(ts, p) for ts, p in self._ufw_hits[src_ip] if ev_ts - cfg.window_sec <= ts <= ev_ts]
            self._ufw_hits[src_ip] = recent

            distinct_ports = {p for _, p in recent if p > 0}
            if len(distinct_ports) >= cfg.ufw_scan_ports_threshold or len(recent) >= cfg.ufw_burst_threshold:
                sample_ports = ", ".join(str(p) for p in sorted(distinct_ports)[:6])
                sev = "WARNING" if is_external_ip(src_ip) else "INFO"
                if await self._emit_incident(
                    source_log="ufw.log",
                    event_type="PORT_SCAN",
                    severity=sev,
                    source_ip=src_ip,
                    target_service=f"ufw ({proto})",
                    target_user=f"ports: {sample_ports}" if sample_ports else "",
                    attempts_count=len(recent),
                    summary=(
                        f"Possibile port scan o flood bloccato da UFW: {len(recent)} pacchetti "
                        f"su {len(distinct_ports)} porte distinte da {src_ip}."
                    ),
                ):
                    alerts += 1
        return alerts

    async def _process_caddy_lines(self, lines: List[str], now: float) -> int:
        alerts = 0
        cfg = self.settings.access_monitor
        for line in lines:
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                rec = json.loads(stripped)
            except Exception:
                continue

            try:
                status = int(rec.get("status") or 0)
            except (TypeError, ValueError):
                continue
            ev_ts = now
            try:
                rec_ts = float(rec.get("ts")) if rec.get("ts") is not None else None
                if rec_ts is not None and rec_ts <= now + 300:
                    ev_ts = rec_ts
            except (TypeError, ValueError):
                pass
            req = rec.get("request") or {}
            raw_ip = str(req.get("client_ip") or req.get("remote_ip") or "").strip()
            if not raw_ip:
                continue
            # Strip :port when IPv4:port or [IPv6]:port
            if raw_ip.startswith("[") and "]" in raw_ip:
                ip = raw_ip[1:raw_ip.index("]")]
            elif raw_ip.count(":") == 1 and "." in raw_ip:
                ip = raw_ip.split(":", 1)[0]
            else:
                ip = raw_ip

            host = str(req.get("host") or "caddy").strip()
            uri = str(req.get("uri") or "/").split("?", 1)[0]
            uri_lower = uri.lower()

            is_auth_err = status in (401, 403) or (
                status == 400 and any(p in uri_lower for p in _SENSITIVE_AUTH_PATHS)
            )
            if is_auth_err:
                self._http_auth_failures[ip].append((ev_ts, host))
                recent = [it for it in self._http_auth_failures[ip] if ev_ts - cfg.window_sec <= it[0] <= ev_ts]
                self._http_auth_failures[ip] = recent
                if len(recent) >= cfg.http_auth_fail_threshold:
                    hosts = ", ".join(sorted({h for _, h in recent})[:3])
                    sev = "CRITICAL" if is_external_ip(ip) else "WARNING"
                    if await self._emit_incident(
                        source_log="caddy/access.log",
                        event_type="HTTP_AUTH_BRUTE_FORCE",
                        severity=sev,
                        source_ip=ip,
                        target_service=hosts or "caddy",
                        attempts_count=len(recent),
                        summary=f"Rilevati {len(recent)} errori HTTP {status} (autenticazione negata) su {hosts} da {ip}.",
                    ):
                        alerts += 1
                continue

            if status in (400, 404):
                is_exploit_probe = any(tok in uri_lower for tok in _HTTP_PROBE_TOKENS)
                self._http_scan_hits[ip].append((ev_ts, uri_lower))
                recent_scans = [it for it in self._http_scan_hits[ip] if ev_ts - cfg.window_sec <= it[0] <= ev_ts]
                self._http_scan_hits[ip] = recent_scans
                distinct_uris = {u for _, u in recent_scans}
                probe_count = sum(1 for _, u in recent_scans if any(tok in u for tok in _HTTP_PROBE_TOKENS))

                if (is_exploit_probe and probe_count >= 3) or len(distinct_uris) >= cfg.http_scan_threshold:
                    sev = "CRITICAL" if is_external_ip(ip) else "WARNING"
                    if await self._emit_incident(
                        source_log="caddy/access.log",
                        event_type="HTTP_PROBE_SCAN",
                        severity=sev,
                        source_ip=ip,
                        target_service=host,
                        target_user=uri[:80],
                        attempts_count=len(recent_scans),
                        summary=f"Possibile web vulnerability scan su {host} da {ip} ({len(distinct_uris)} URI sospetti/404).",
                    ):
                        alerts += 1
        return alerts

    async def scan_once(self) -> int:
        """Performs one incremental pass over all configured access/firewall logs."""
        now = time.time()
        self._prune_window(now)
        sources = self._get_log_sources()
        total_alerts = 0

        auth_lines = self._read_new_lines("auth", sources["auth"])
        if auth_lines:
            total_alerts += await self._process_auth_lines(auth_lines, now)

        f2b_lines = self._read_new_lines("fail2ban", sources["fail2ban"])
        if f2b_lines:
            total_alerts += await self._process_fail2ban_lines(f2b_lines, now)

        ha_lines = self._read_new_lines("home_assistant", sources["home_assistant"])
        if ha_lines:
            total_alerts += await self._process_ha_lines(ha_lines, now)

        ufw_lines = self._read_new_lines("ufw", sources["ufw"])
        if ufw_lines:
            total_alerts += await self._process_ufw_lines(ufw_lines, now)

        caddy_lines = self._read_new_lines("caddy", sources["caddy"])
        if caddy_lines:
            total_alerts += await self._process_caddy_lines(caddy_lines, now)

        self.scans_count += 1
        self.last_scan_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        return total_alerts

    async def run(self):
        self._running = True
        poll_interval = max(5, int(self.settings.access_monitor.poll_interval_sec))
        logger.info(f"Starting AccessLogAgent (poll_interval={poll_interval}s)...")
        status = self.get_status()
        readable = [k for k, v in status["sources"].items() if v["readable"]]
        missing = [k for k, v in status["sources"].items() if not v["readable"]]
        logger.info(f"AccessLogAgent active logs: readable={readable}, unavailable={missing}")

        while self._running:
            try:
                await self.scan_once()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in AccessLogAgent cycle: {e}")

            try:
                await asyncio.sleep(poll_interval)
            except asyncio.CancelledError:
                break
