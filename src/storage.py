import os
import ipaddress
import json
import sqlite3
import datetime
from contextlib import contextmanager
from typing import Iterator, Optional, List, Dict, Any

_GENERIC_HOSTNAMES = {"localhost", "unknown", "device", "dispositivo", "android-dhcp"}


def _normalize_mac(mac: str) -> str:
    cleaned = (mac or "").strip().upper().replace("-", ":")
    if not cleaned or cleaned == "00:00:00:00:00:00":
        return ""
    return cleaned


def _is_meaningful_hostname(hostname: str, ip: str = "") -> bool:
    h = (hostname or "").strip()
    if not h or h == ip or h.lower() in _GENERIC_HOSTNAMES:
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        return True

class StorageEngine:
    def __init__(self, db_path: str = "/app/data/hunter_decisions.db"):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self.init_db()

    @contextmanager
    def _get_connection(self) -> Iterator[sqlite3.Connection]:
        """Yields a connection that commits on success, rolls back on error and is ALWAYS closed.

        (``with sqlite3.connect(...)`` alone only manages the transaction, never closes the handle.)
        """
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 5000;")
            with conn:
                yield conn
        finally:
            conn.close()

    def init_db(self):
        with self._get_connection() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain_pattern TEXT NOT NULL,
                client_scope TEXT DEFAULT 'GLOBAL',
                action TEXT CHECK(action IN ('BLOCK', 'ALLOW', 'SNOOZE')) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NULL,
                notes TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_pattern_client 
            ON decisions(domain_pattern, client_scope);

            CREATE TABLE IF NOT EXISTS candidates_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                entropy_score REAL NOT NULL,
                query_count INTEGER DEFAULT 1,
                gemini_classification TEXT,
                gemini_summary TEXT,
                status TEXT CHECK(status IN ('PENDING', 'NOTIFIED', 'APPROVED', 'DISMISSED')) DEFAULT 'PENDING',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_candidates_domain ON candidates_log(domain);
            CREATE INDEX IF NOT EXISTS idx_candidates_status ON candidates_log(status);

            CREATE TABLE IF NOT EXISTS daemon_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS domain_cooldowns (
                domain TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                reason TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (domain, client_ip)
            );
            CREATE INDEX IF NOT EXISTS idx_cooldown_lookup ON domain_cooldowns(domain, client_ip, expires_at);

            CREATE TABLE IF NOT EXISTS network_devices (
                ip TEXT PRIMARY KEY,
                mac TEXT DEFAULT '',
                hostname TEXT DEFAULT '',
                vendor TEXT DEFAULT '',
                category TEXT DEFAULT 'DEVICE',
                icon TEXT DEFAULT '🔌',
                approval_status TEXT CHECK(approval_status IN ('APPROVED', 'PENDING', 'BLOCKED')) DEFAULT 'APPROVED',
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                notes TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_devices_status ON network_devices(approval_status);

            CREATE TABLE IF NOT EXISTS audit_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                health_score INTEGER NOT NULL,
                devices_scanned INTEGER DEFAULT 0,
                open_ports_count INTEGER DEFAULT 0,
                threats_found INTEGER DEFAULT 0,
                dns_healthy BOOLEAN DEFAULT 1,
                report_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_history(timestamp);

            CREATE TABLE IF NOT EXISTS access_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_log TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                target_user TEXT DEFAULT '',
                target_service TEXT DEFAULT '',
                attempts_count INTEGER DEFAULT 1,
                summary TEXT NOT NULL,
                status TEXT DEFAULT 'DETECTED',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_access_events_created ON access_events(created_at);
            CREATE INDEX IF NOT EXISTS idx_access_events_ip ON access_events(source_ip);
            """)

    def get_checkpoint(self, key: str = "last_query_time") -> Optional[str]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT value FROM daemon_state WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else None

    def set_checkpoint(self, key: str, value: str):
        with self._get_connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO daemon_state (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)",
                (key, value)
            )

    def match_decision(self, domain: str, client_ip: str) -> Optional[Dict[str, Any]]:
        """
        Matches domain and client against decisions using exact match and hierarchical wildcard patterns.
        E.g. for a.b.lge.com, checks:
        - exact 'a.b.lge.com'
        - '*.b.lge.com'
        - '*.lge.com'
        - '*.com'
        First checks client_scope == client_ip, then client_scope == 'GLOBAL'.
        Filters out expired decisions.
        """
        domain = domain.lower().strip(".")
        labels = domain.split(".")
        patterns = [domain]
        # Build wildcard patterns
        for i in range(1, len(labels)):
            patterns.append("*." + ".".join(labels[i:]))

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        with self._get_connection() as conn:
            # Check client-specific first, then global
            for scope in (client_ip, "GLOBAL"):
                placeholders = ",".join(["?"] * len(patterns))
                query = f"""
                SELECT domain_pattern, client_scope, action, expires_at 
                FROM decisions 
                WHERE client_scope = ? 
                  AND domain_pattern IN ({placeholders})
                  AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY length(domain_pattern) DESC
                LIMIT 1
                """
                params = [scope] + patterns + [now_iso]
                row = conn.execute(query, params).fetchone()
                if row:
                    return dict(row)
        return None

    def record_decision(self, domain_pattern: str, client_scope: str = "GLOBAL", 
                        action: str = "BLOCK", expires_at: Optional[str] = None, notes: str = ""):
        domain_pattern = domain_pattern.lower().strip()
        with self._get_connection() as conn:
            conn.execute("""
            INSERT OR REPLACE INTO decisions 
            (domain_pattern, client_scope, action, expires_at, notes, created_at)
            VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """, (domain_pattern, client_scope, action, expires_at, notes))

    def record_candidate(self, domain: str, client_ip: str, entropy: float, 
                         classification: str = "", summary: str = "", status: str = "PENDING") -> int:
        with self._get_connection() as conn:
            cursor = conn.execute("""
            INSERT INTO candidates_log 
            (domain, client_ip, entropy_score, gemini_classification, gemini_summary, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """, (domain, client_ip, entropy, classification, summary, status))
            return cursor.lastrowid

    def update_candidate_status(self, candidate_id: int, status: str, classification: str = "", summary: str = ""):
        if classification or summary:
            with self._get_connection() as conn:
                conn.execute("UPDATE candidates_log SET status = ?, gemini_classification = ?, gemini_summary = ? WHERE id = ?", (status, classification, summary, candidate_id))
            return
        with self._get_connection() as conn:
            conn.execute("UPDATE candidates_log SET status = ? WHERE id = ?", (status, candidate_id))

    def cleanup_expired_decisions(self) -> int:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute("DELETE FROM decisions WHERE expires_at IS NOT NULL AND expires_at <= ?", (now_iso,))
            return cursor.rowcount

    def set_cooldown(self, domain: str, client_ip: str = "GLOBAL", duration_seconds: int = 86400, reason: str = "BENIGN"):
        domain = domain.lower().strip(".")
        expires_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=duration_seconds)).isoformat()
        with self._get_connection() as conn:
            conn.execute("""
            INSERT OR REPLACE INTO domain_cooldowns (domain, client_ip, expires_at, reason, created_at)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
            """, (domain, client_ip, expires_at, reason))

    def is_in_cooldown(self, domain: str, client_ip: str = "GLOBAL") -> bool:
        domain = domain.lower().strip(".")
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._get_connection() as conn:
            row = conn.execute("""
            SELECT 1 FROM domain_cooldowns 
            WHERE domain = ? AND (client_ip = ? OR client_ip = 'GLOBAL') AND expires_at > ?
            LIMIT 1
            """, (domain, client_ip, now_iso)).fetchone()
            return row is not None

    def cleanup_expired_cooldowns(self) -> int:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute("DELETE FROM domain_cooldowns WHERE expires_at <= ?", (now_iso,))
            return cursor.rowcount

    def get_recent_candidates(self, limit: int = 15) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT id, domain, client_ip, entropy_score, query_count, gemini_classification, gemini_summary, status, created_at "
                "FROM candidates_log ORDER BY id DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_decision_counts(self) -> Dict[str, int]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT action, COUNT(*) as cnt FROM decisions GROUP BY action"
            ).fetchall()
            return {r["action"]: r["cnt"] for r in rows}

    def upsert_device(self, ip: str, mac: str = "", hostname: str = "", vendor: str = "", 
                      category: str = "DEVICE", icon: str = "🔌", default_status: str = "APPROVED",
                      notes: str = "") -> tuple[bool, Dict[str, Any]]:
        """
        Upserts a device by IP, deduplicating known devices across DHCP IP changes via MAC or meaningful hostname.
        Returns (is_new, device_dict).
        """
        norm_mac = _normalize_mac(mac)
        clean_host = (hostname or "").strip()
        meaningful_host = _is_meaningful_hostname(clean_host, ip)

        with self._get_connection() as conn:
            existing = conn.execute("SELECT * FROM network_devices WHERE ip = ?", (ip,)).fetchone()
            if existing:
                conn.execute("""
                UPDATE network_devices 
                SET last_seen = CURRENT_TIMESTAMP,
                    hostname = CASE WHEN (hostname = '' OR hostname IS NULL OR hostname = ip) AND ? != '' THEN ? ELSE hostname END,
                    mac = CASE WHEN (mac = '' OR mac IS NULL) AND ? != '' THEN ? ELSE mac END,
                    vendor = CASE WHEN (vendor = '' OR vendor IS NULL) AND ? != '' THEN ? ELSE vendor END,
                    category = CASE WHEN category = 'DEVICE' AND ? != 'DEVICE' THEN ? ELSE category END,
                    icon = CASE WHEN icon = '🔌' AND ? != '🔌' THEN ? ELSE icon END
                WHERE ip = ?
                """, (clean_host, clean_host, norm_mac, norm_mac, vendor, vendor, category, category, icon, icon, ip))
                row = conn.execute("SELECT * FROM network_devices WHERE ip = ?", (ip,)).fetchone()
                return False, dict(row)

            # Check if this physical device is already known under another DHCP IP (by MAC or meaningful hostname)
            matched = None
            if norm_mac:
                matched = conn.execute(
                    "SELECT * FROM network_devices WHERE UPPER(mac) = ? ORDER BY last_seen DESC LIMIT 1",
                    (norm_mac,)
                ).fetchone()
            if matched is None and meaningful_host:
                matched = conn.execute(
                    "SELECT * FROM network_devices WHERE LOWER(hostname) = LOWER(?) ORDER BY last_seen DESC LIMIT 1",
                    (clean_host,)
                ).fetchone()
                # Hostnames are self-declared (DHCP option 12) and trivially spoofable: never let a device
                # with a *different* known MAC inherit another device's record and approval status.
                if matched is not None:
                    known_mac = _normalize_mac(matched["mac"])
                    if known_mac and norm_mac and known_mac != norm_mac:
                        matched = None

            if matched:
                old_ip = matched["ip"]
                merged_host = matched["hostname"] if _is_meaningful_hostname(matched["hostname"], old_ip) else clean_host
                merged_mac = _normalize_mac(matched["mac"]) or norm_mac
                merged_vendor = matched["vendor"] or vendor
                merged_cat = matched["category"] if matched["category"] != "DEVICE" else category
                merged_icon = matched["icon"] if matched["icon"] != "🔌" else icon
                # Migrate the known device record to its new DHCP IP cleanly (avoids duplicate tiles & false alerts)
                conn.execute("""
                UPDATE network_devices
                SET ip = ?,
                    last_seen = CURRENT_TIMESTAMP,
                    hostname = ?,
                    mac = ?,
                    vendor = ?,
                    category = ?,
                    icon = ?
                WHERE ip = ?
                """, (ip, merged_host, merged_mac, merged_vendor, merged_cat, merged_icon, old_ip))
                row = conn.execute("SELECT * FROM network_devices WHERE ip = ?", (ip,)).fetchone()
                return False, dict(row)

            conn.execute("""
            INSERT INTO network_devices (ip, mac, hostname, vendor, category, icon, approval_status, first_seen, last_seen, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?)
            """, (ip, norm_mac, clean_host, vendor, category, icon, default_status, notes))
            row = conn.execute("SELECT * FROM network_devices WHERE ip = ?", (ip,)).fetchone()
            return True, dict(row)

    def deduplicate_devices(self) -> int:
        """
        Merges duplicate network_devices rows sharing the same meaningful APPROVED hostname
        or the same non-empty MAC address, keeping the most recently seen entry.
        """
        removed = 0
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM network_devices ORDER BY last_seen DESC, first_seen DESC"
            ).fetchall()
            seen_macs: set[str] = set()
            seen_hosts: dict[str, set[str]] = {}
            for r in rows:
                ip = r["ip"]
                mac = _normalize_mac(r["mac"])
                host = (r["hostname"] or "").strip()
                status = r["approval_status"]
                if mac:
                    if mac in seen_macs:
                        conn.execute("DELETE FROM network_devices WHERE ip = ?", (ip,))
                        removed += 1
                        continue
                    seen_macs.add(mac)
                if status == "APPROVED" and _is_meaningful_hostname(host, ip):
                    # Same name but distinct known hardware (e.g. two phones both called "iPhone")
                    # are different devices: merge only when the MACs cannot conflict.
                    hkey = host.lower()
                    macs_for_host = seen_hosts.setdefault(hkey, set())
                    if macs_for_host and (not mac or "" in macs_for_host):
                        conn.execute("DELETE FROM network_devices WHERE ip = ?", (ip,))
                        removed += 1
                        continue
                    macs_for_host.add(mac)
        return removed

    def get_devices(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            if status:
                rows = conn.execute("SELECT * FROM network_devices WHERE approval_status = ? ORDER BY last_seen DESC", (status,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM network_devices ORDER BY last_seen DESC").fetchall()
            return [dict(r) for r in rows]

    def get_device(self, ip: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM network_devices WHERE ip = ?", (ip,)).fetchone()
            return dict(row) if row else None

    def set_device_status(self, ip: str, status: str, notes: Optional[str] = None) -> bool:
        with self._get_connection() as conn:
            if notes is not None:
                cursor = conn.execute("UPDATE network_devices SET approval_status = ?, notes = ? WHERE ip = ?", (status, notes, ip))
            else:
                cursor = conn.execute("UPDATE network_devices SET approval_status = ? WHERE ip = ?", (status, ip))
            return cursor.rowcount > 0

    def is_device_approved(self, ip: str) -> bool:
        with self._get_connection() as conn:
            row = conn.execute("SELECT approval_status FROM network_devices WHERE ip = ?", (ip,)).fetchone()
            if not row:
                return True
            return row["approval_status"] == "APPROVED"

    def save_audit_report(self, health_score: int, devices_scanned: int, open_ports: int, 
                          threats_found: int, dns_healthy: bool, report: Dict[str, Any]) -> int:
        with self._get_connection() as conn:
            cursor = conn.execute("""
            INSERT INTO audit_history (health_score, devices_scanned, open_ports_count, threats_found, dns_healthy, report_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """, (health_score, devices_scanned, open_ports, threats_found, 1 if dns_healthy else 0, json.dumps(report)))
            return cursor.lastrowid

    def get_latest_audit(self) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM audit_history ORDER BY id DESC LIMIT 1").fetchone()
            if row:
                d = dict(row)
                d["report"] = json.loads(d["report_json"])
                return d
            return None

    def record_access_event(
        self,
        source_log: str,
        event_type: str,
        severity: str,
        source_ip: str,
        summary: str,
        target_user: str = "",
        target_service: str = "",
        attempts_count: int = 1,
        status: str = "DETECTED",
    ) -> int:
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO access_events
                (source_log, event_type, severity, source_ip, target_user, target_service, attempts_count, summary, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (source_log, event_type, severity, source_ip, target_user, target_service, attempts_count, summary, status),
            )
            return cursor.lastrowid

    def get_recent_access_events(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT id, source_log, event_type, severity, source_ip, target_user, target_service, attempts_count, summary, status, created_at "
                "FROM access_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_access_event_summary(self, hours: int = 24) -> Dict[str, Any]:
        cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        with self._get_connection() as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM access_events WHERE created_at >= ?",
                (cutoff,),
            ).fetchone()[0]
            by_type = {
                r["event_type"]: r["cnt"]
                for r in conn.execute(
                    "SELECT event_type, COUNT(*) as cnt FROM access_events WHERE created_at >= ? GROUP BY event_type",
                    (cutoff,),
                ).fetchall()
            }
            by_severity = {
                r["severity"]: r["cnt"]
                for r in conn.execute(
                    "SELECT severity, COUNT(*) as cnt FROM access_events WHERE created_at >= ? GROUP BY severity",
                    (cutoff,),
                ).fetchall()
            }
            return {"window_hours": hours, "total": total, "by_type": by_type, "by_severity": by_severity}

    def prune_history(self, retention_days: int = 90) -> Dict[str, int]:
        """Deletes history rows older than ``retention_days`` (decisions and devices are never pruned)."""
        if retention_days <= 0:
            return {}
        cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=retention_days)).strftime("%Y-%m-%d %H:%M:%S")
        removed: Dict[str, int] = {}
        with self._get_connection() as conn:
            for table, column in (
                ("candidates_log", "created_at"),
                ("access_events", "created_at"),
                ("audit_history", "timestamp"),
            ):
                cur = conn.execute(f"DELETE FROM {table} WHERE {column} < ?", (cutoff,))  # noqa: S608 - fixed identifiers
                if cur.rowcount:
                    removed[table] = cur.rowcount
        return removed
