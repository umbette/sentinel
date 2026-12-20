"""
Sentinel Network & Threat Exposure Audit Engine (Scan on Demand)
==============================================================
Performs comprehensive real-time network hygiene, Wi-Fi device discovery,
vulnerability exposure probes (UPnP & dangerous open IoT ports), retrospective
threat hunting on recent DNS logs, and local DNS resolver health verification.
"""

import asyncio
import base64
from collections import defaultdict
import datetime
import ipaddress
import logging
from pathlib import Path
import re
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple

import aiohttp
from src.config import Settings
from src.crypto_shield import evaluate_crypto_financial_threat
from src.device_resolver import DeviceResolver
from src.device_shield import evaluate_device_shield
from src.dynamic_pricing import evaluate_dynamic_pricing_tracker
from src.heuristics import HeuristicsEngine
from src.storage import StorageEngine

logger = logging.getLogger("sentinel.audit")

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")

PUBLIC_DOH_BYPASS_DOMAINS: Set[str] = {
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
}

HIGH_RISK_PORTS = [
    {
        "port": 23,
        "service": "Telnet",
        "severity": "CRITICAL",
        "desc": "Shell Telnet non protetta (vettore primario botnet Mirai / Badbox)",
    },
    {
        "port": 554,
        "service": "RTSP Video",
        "severity": "WARNING",
        "desc": "Streaming video RTSP in chiaro esposto sulla LAN",
    },
    {
        "port": 80,
        "service": "HTTP Admin",
        "severity": "INFO",
        "desc": "Pannello web non cifrato",
    },
    {
        "port": 8080,
        "service": "HTTP-Alt / Proxy",
        "severity": "INFO",
        "desc": "Porta web secondaria o proxy aperta",
    },
    {
        "port": 1900,
        "service": "UPnP SSDP",
        "severity": "WARNING",
        "desc": "Servizio UPnP attivo (rischio apertura automatica porte verso l'esterno)",
    },
]


# Concurrent TCP probes during a port audit (keeps the scan fast without flooding the LAN)
PORT_PROBE_CONCURRENCY = 64
# Only devices seen recently are probed: stale DHCP leases just add timeouts
PORT_PROBE_MAX_DEVICE_AGE_DAYS = 7
PORT_PROBE_MAX_DEVICES = 64


def read_default_gateway(route_path: str = "/proc/net/route") -> str:
    """Returns the IPv4 default gateway with the lowest metric from /proc/net/route ('' if unknown)."""
    best: Tuple[int, str] = (1 << 31, "")
    try:
        lines = Path(route_path).read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
    except OSError:
        return ""
    for line in lines:
        parts = line.split()
        if len(parts) < 7 or parts[1] != "00000000" or parts[0].startswith(("docker", "br-", "veth", "lo")):
            continue
        try:
            gw_raw = int(parts[2], 16)
            metric = int(parts[6])
        except ValueError:
            continue
        if gw_raw == 0:
            continue
        gw_ip = str(ipaddress.IPv4Address(gw_raw.to_bytes(4, "little")))
        if metric < best[0]:
            best = (metric, gw_ip)
    return best[1]


def _recently_seen(device: Dict[str, Any], max_age_days: int) -> bool:
    raw = str(device.get("last_seen") or "")
    if not raw:
        return True
    try:
        seen = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return True
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=datetime.timezone.utc)
    return (datetime.datetime.now(datetime.timezone.utc) - seen) <= datetime.timedelta(days=max_age_days)


class NetworkAuditEngine:
    def __init__(
        self,
        settings: Settings,
        storage: StorageEngine,
        resolver: DeviceResolver,
        heuristics: Optional[HeuristicsEngine] = None,
        adguard_rules: Optional[Any] = None,
    ):
        self.settings = settings
        self.storage = storage
        self.resolver = resolver
        self.heuristics = heuristics or HeuristicsEngine()
        self.adguard_rules = adguard_rules

    def _adguard_headers(self) -> Dict[str, str]:
        creds = f"{self.settings.adguard.username}:{self.settings.adguard.password}".encode("utf-8")
        return {"Authorization": f"Basic {base64.b64encode(creds).decode('ascii')}"}

    async def _adguard_has_client(self, session: aiohttp.ClientSession, ip: str, max_pages: int = 20) -> Optional[bool]:
        """
        Whether AdGuard's querylog (its whole retention) holds at least one query from ``ip``.
        AdGuard scans the log in bounded windows: a short or empty page does NOT mean the end of the
        history, only an empty/unchanged ``oldest`` cursor does. ``search=`` is a substring match, so
        results are filtered on the exact client. None = could not tell (API error or page budget).
        """
        older_than = ""
        for _ in range(max_pages):
            url = f"{self.settings.adguard.base_url}/control/querylog?limit=1000&search={urllib.parse.quote(ip)}"
            if older_than:
                url += f"&older_than={urllib.parse.quote(older_than, safe=':')}"
            try:
                async with session.get(url, headers=self._adguard_headers(), timeout=10.0) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json()
            except Exception:
                return None
            page = data.get("data") or []
            if any(e.get("client") == ip for e in page):
                return True
            oldest = data.get("oldest") or ""
            if not oldest or oldest == older_than:
                return False  # whole retention scanned
            older_than = oldest
            await asyncio.sleep(0.1)
        return None

    async def audit_dns_coverage(
        self, session: Optional[aiohttp.ClientSession], arp_table: List[Dict[str, str]], gateway_ip: str = ""
    ) -> Dict[str, Any]:
        """
        Finds LAN hosts that are online (ARP) but have never queried AdGuard: they use another resolver
        (router DNS, hardcoded 8.8.8.8, Android "Private DNS"/DoT, DoH) and escape every block and alert.
        """
        result: Dict[str, Any] = {"checked": 0, "invisible": [], "error": None}
        if session is None:
            result["error"] = "no session"
            return result
        devices = self.storage.get_devices() if hasattr(self.storage, "get_devices") else []
        by_mac = {str(d.get("mac") or "").upper(): d for d in devices if d.get("mac")}
        by_ip = {d.get("ip"): d for d in devices}
        since_day = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=30)).strftime("%Y-%m-%d")
        recently_counted = set()
        if hasattr(self.storage, "get_traffic_since"):
            try:
                recently_counted = {row["client_ip"] for row in self.storage.get_traffic_since(since_day)}
            except Exception:
                recently_counted = set()
        for host in arp_table:
            ip = host.get("ip", "")
            if not ip or ip == gateway_ip:
                continue
            if ip in recently_counted:
                result["checked"] += 1
                continue
            seen = await self._adguard_has_client(session, ip)
            if seen is None:
                continue
            result["checked"] += 1
            if not seen:
                dev = by_mac.get(str(host.get("mac") or "").upper()) or by_ip.get(ip) or {}
                name = dev.get("hostname") or ip
                result["invisible"].append({"ip": ip, "mac": host.get("mac", ""), "name": name})
        return result

    async def audit_rule_enforcement(self) -> Dict[str, Any]:
        """Checks with AdGuard that every Sentinel-written block/quarantine rule is really enforced."""
        if self.adguard_rules is None:
            return {"checked": 0, "enforced": 0, "ineffective": [], "error": "not configured"}
        try:
            return await self.adguard_rules.verify_all()
        except Exception as exc:
            return {"checked": 0, "enforced": 0, "ineffective": [], "error": str(exc)}

    async def probe_port(self, ip: str, port: int, timeout: float = 0.25) -> bool:
        """Asynchronously probes a TCP port on a target IP with a strict timeout."""
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except (asyncio.TimeoutError, OSError, ConnectionRefusedError):
            return False
        except Exception:
            return False

    async def audit_devices(
        self, session: Optional[aiohttp.ClientSession] = None
    ) -> Dict[str, Any]:
        """Discovers active Wi-Fi and LAN devices, enriches metadata, and checks admission status."""
        base_url = self.settings.adguard.base_url
        creds = f"{self.settings.adguard.username}:{self.settings.adguard.password}".encode(
            "utf-8"
        )
        headers = {
            "Authorization": f"Basic {base64.b64encode(creds).decode('ascii')}"
        }

        # 1. Pull clients from AdGuard Home API if reachable
        if session:
            try:
                async with session.get(
                    f"{base_url}/control/clients", headers=headers, timeout=3.0
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        # Persistent (named) clients carry their IPs/MACs in "ids"; auto clients in "ip".
                        clients = []
                        for pc in data.get("clients") or []:
                            ids = [str(i).strip() for i in (pc.get("ids") or []) if i]
                            pc_mac = next((i for i in ids if _MAC_RE.match(i)), "")
                            for cid in ids:
                                if cid != pc_mac:
                                    clients.append({"ip": cid, "name": pc.get("name", ""), "mac": pc_mac, "named": True})
                        clients += data.get("auto_clients") or []
                        for c in clients:
                            ip = (c.get("ip") or "").strip()
                            if not ip:
                                continue
                            try:
                                parsed_ip = ipaddress.ip_address(ip)
                                if (
                                    parsed_ip.is_loopback
                                    or parsed_ip.is_link_local
                                    or parsed_ip.is_multicast
                                    or parsed_ip.is_unspecified
                                    or parsed_ip in ipaddress.ip_network("172.16.0.0/12")
                                ):
                                    continue
                            except ValueError:
                                continue
                            name = c.get("name", "")
                            mac = self.resolver.get_mac(ip) or c.get("mac", "")  # observed MAC first: configured ones can be stale
                            icon, cat = self.resolver.categorize_device(name or ip)
                            self.storage.upsert_device(
                                ip=ip,
                                mac=mac,
                                hostname=name,
                                category=cat,
                                icon=icon,
                                name_is_authoritative=bool(c.get("named")),
                            )
            except Exception as e:
                logger.debug(f"Audit could not query AdGuard clients: {e}")

        # 2. Retrieve registered devices from StorageEngine honestly (never seed synthetic devices)
        stored_devices = self.storage.get_devices() or []

        approved = [d for d in stored_devices if d.get("approval_status") == "APPROVED"]
        pending = [d for d in stored_devices if d.get("approval_status") == "PENDING"]
        blocked = [d for d in stored_devices if d.get("approval_status") == "BLOCKED"]

        return {
            "total_devices": len(stored_devices),
            "approved_count": len(approved),
            "pending_count": len(pending),
            "blocked_count": len(blocked),
            "devices": stored_devices,
        }

    async def audit_vulnerabilities(
        self, devices: List[Dict[str, Any]], check_ports: bool = True
    ) -> Dict[str, Any]:
        """Probes high-risk ports and checks for UPnP / insecure services across discovered devices."""
        exposures = []
        upnp_detected = False

        if not check_ports or not devices:
            return {
                "open_ports_count": 0,
                "exposures": [],
                "upnp_detected": False,
                "high_risk_count": 0,
            }

        # Probe every recently seen device (previously only the first 10 were checked),
        # bounded by a semaphore so the scan stays fast without flooding the LAN.
        target_ips = [
            d["ip"] for d in devices
            if d.get("ip") and _recently_seen(d, PORT_PROBE_MAX_DEVICE_AGE_DAYS)
        ][:PORT_PROBE_MAX_DEVICES]
        sem = asyncio.Semaphore(PORT_PROBE_CONCURRENCY)

        async def _check_target(target_ip: str, item: Dict[str, Any]):
            port = item["port"]
            async with sem:
                is_open = await self.probe_port(target_ip, port, timeout=0.25)
            if is_open:
                return {
                    "ip": target_ip,
                    "port": port,
                    "service": item["service"],
                    "severity": item["severity"],
                    "desc": item["desc"],
                }
            return None

        tasks = []
        for ip in target_ips:
            for item in HIGH_RISK_PORTS:
                tasks.append(_check_target(ip, item))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for res in results:
            if isinstance(res, dict) and res is not None:
                exposures.append(res)
                if res.get("port") in (1900, 5000):
                    upnp_detected = True

        high_risk_count = sum(
            1 for e in exposures if e.get("severity") in ("CRITICAL", "WARNING")
        )

        return {
            "open_ports_count": len(exposures),
            "high_risk_count": high_risk_count,
            "exposures": exposures,
            "upnp_detected": upnp_detected,
        }

    async def audit_threat_backtracking(
        self, session: Optional[aiohttp.ClientSession] = None
    ) -> Dict[str, Any]:
        """
        Historical Threat Hunting: Backtracks recent DNS queries against threat signatures,
        crypto drainers, dynamic pricing networks, and high entropy (DGA / C2 beaconing).
        """
        flagged_queries = []
        total_queries = 0

        # Query AdGuard Home querylog if session provided
        if session:
            base_url = self.settings.adguard.base_url
            creds = f"{self.settings.adguard.username}:{self.settings.adguard.password}".encode(
                "utf-8"
            )
            headers = {
                "Authorization": f"Basic {base64.b64encode(creds).decode('ascii')}"
            }
            try:
                async with session.get(
                    f"{base_url}/control/querylog?limit=200",
                    headers=headers,
                    timeout=3.0,
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        entries = data.get("data", [])
                        total_queries = len(entries)
                        for entry in entries:
                            reason = entry.get("reason", "")
                            if reason and reason != "NotFilteredNotFound":
                                continue

                            q = entry.get("question", {})
                            domain = q.get("name", "").lower().strip(".")
                            client_ip = entry.get("client", "")
                            if not domain:
                                continue
                            # Same rule as live ingestion: a domain the user already allowed or
                            # blocked is handled, not a threat to report again
                            if self.storage.match_decision(domain, client_ip):
                                continue

                            # 1. Crypto & Financial drainer check
                            crypto = evaluate_crypto_financial_threat(domain)
                            if crypto:
                                flagged_queries.append(
                                    {
                                        "domain": domain,
                                        "client_ip": client_ip,
                                        "type": "CRYPTO_DRAINER",
                                        "severity": "CRITICAL",
                                        "desc": crypto.description,
                                    }
                                )
                                continue

                            # 2. Dynamic Pricing / Fingerprinting check
                            pricing = evaluate_dynamic_pricing_tracker(domain)
                            if pricing:
                                flagged_queries.append(
                                    {
                                        "domain": domain,
                                        "client_ip": client_ip,
                                        "type": "DYNAMIC_PRICING",
                                        "severity": "WARNING",
                                        "desc": f"Profilatore {pricing.tracker_name}",
                                    }
                                )
                                continue

                            # 3. Device Shield exfiltration check
                            dev_match = evaluate_device_shield(domain)
                            if dev_match:
                                flagged_queries.append(
                                    {
                                        "domain": domain,
                                        "client_ip": client_ip,
                                        "type": dev_match.shield_type,
                                        "severity": "WARNING",
                                        "desc": dev_match.description,
                                    }
                                )
                                continue

                            # 4. Multi-Label Entropy check
                            is_dga, entropy, _ = self.heuristics.evaluate_entropy(
                                domain
                            )
                            if is_dga:
                                flagged_queries.append(
                                    {
                                        "domain": domain,
                                        "client_ip": client_ip,
                                        "type": "HIGH_ENTROPY_DGA",
                                        "severity": "CRITICAL",
                                        "desc": f"Possibile C2 beaconing (Entropia H={entropy:.2f})",
                                    }
                                )
                                continue

                            # 5. Public DoH Bypass attempt check (unfiltered queries to encrypted DNS endpoints)
                            reason = entry.get("reason", "")
                            if (
                                reason == "NotFilteredNotFound"
                                and domain in PUBLIC_DOH_BYPASS_DOMAINS
                            ):
                                flagged_queries.append(
                                    {
                                        "domain": domain,
                                        "client_ip": client_ip,
                                        "type": "DOH_BYPASS_ATTEMPT",
                                        "severity": "WARNING",
                                        "desc": "Tentativo di bypass DNS locale tramite resolver DoH pubblico",
                                    }
                                )
            except Exception as e:
                logger.debug(f"Audit could not query AdGuard querylog: {e}")

        # Also inspect candidates_log in StorageEngine for recent unresolved threats
        retro_hours = int(getattr(getattr(self.settings, "audit", None), "retrospective_hours", 48))
        cutoff_dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=retro_hours)
        seen_flagged = {(q.get("domain", ""), q.get("client_ip", "")) for q in flagged_queries}
        recent_candidates = self.storage.get_recent_candidates(limit=25)
        for cand in recent_candidates:
            if cand.get("status") not in ("PENDING", "NOTIFIED"):
                continue

            domain = (cand.get("domain") or "").lower().strip(".")
            client_ip = cand.get("client_ip", "")
            if not domain:
                continue

            # Ignore candidates older than retrospective window
            created_raw = cand.get("created_at") or ""
            if created_raw:
                try:
                    created_dt = datetime.datetime.fromisoformat(str(created_raw).replace("Z", "+00:00"))
                    if created_dt.tzinfo is None:
                        created_dt = created_dt.replace(tzinfo=datetime.timezone.utc)
                    if created_dt < cutoff_dt:
                        continue
                except ValueError:
                    pass

            # Ignore domains now known benign, explicitly decided (ALLOW/BLOCK), or non-malware in cooldown
            apex = self.heuristics.get_apex(domain)
            if self.heuristics.is_benign_infrastructure(domain) or self.heuristics.is_known_benign(apex):
                continue
            if self.storage.match_decision(domain, client_ip):
                continue
            c_type = cand.get("gemini_classification") or "ANOMALY"
            if c_type != "DGA_MALWARE" and self.storage.is_in_cooldown(domain, client_ip):
                continue
            if (domain, client_ip) in seen_flagged:
                continue

            seen_flagged.add((domain, client_ip))
            flagged_queries.append(
                {
                    "domain": domain,
                    "client_ip": client_ip,
                    "type": c_type,
                    "severity": "CRITICAL" if c_type in ("DGA_MALWARE", "C2_BOTNET", "MALICIOUS_IP_RESOLUTION") else "WARNING",
                    "desc": cand.get("gemini_summary")
                    or f"Query sospetta con entropia {cand.get('entropy_score', 0):.2f}",
                }
            )

        return {
            "queries_analyzed": max(total_queries, len(recent_candidates)),
            "threats_found": len(flagged_queries),
            "flagged_queries": flagged_queries[:15],
        }

    async def audit_dns_health(
        self, session: Optional[aiohttp.ClientSession] = None
    ) -> Dict[str, Any]:
        """Retries once: a single slow API answer must not be reported as a broken resolver."""
        result = await self._audit_dns_health_once(session)
        if session is not None and not (result["dns_healthy"] and result["filtering_enabled"]):
            await asyncio.sleep(3.0)
            result = await self._audit_dns_health_once(session)
        return result

    async def _audit_dns_health_once(
        self, session: Optional[aiohttp.ClientSession] = None
    ) -> Dict[str, Any]:
        """Verifies local DNS resolver availability, filtering status, rule sync, and response latency."""
        base_url = self.settings.adguard.base_url
        creds = f"{self.settings.adguard.username}:{self.settings.adguard.password}".encode(
            "utf-8"
        )
        headers = {
            "Authorization": f"Basic {base64.b64encode(creds).decode('ascii')}"
        }

        dns_healthy = True
        latency_ms: Optional[float] = None  # unmeasured values stay None: never show invented figures
        filtering_enabled = True
        rules_count: Optional[int] = None
        dnssec_enabled = None
        recursive_upstream = False
        ipv6_disabled = None

        if session:
            try:
                start_t = time.perf_counter()
                async with session.get(
                    f"{base_url}/control/status", headers=headers, timeout=6.0
                ) as resp:
                    latency_ms = round((time.perf_counter() - start_t) * 1000, 1)
                    if resp.status == 200:
                        st_data = await resp.json()
                        dns_healthy = st_data.get("running", True)
                    else:
                        dns_healthy = False

                async with session.get(
                    f"{base_url}/control/filtering/status",
                    headers=headers,
                    timeout=6.0,
                ) as f_resp:
                    if f_resp.status == 200:
                        filt_data = await f_resp.json()
                        filtering_enabled = filt_data.get("enabled", True)
                        rules_count = len(filt_data.get("user_rules", []))

                async with session.get(
                    f"{base_url}/control/dns_info",
                    headers=headers,
                    timeout=6.0,
                ) as d_resp:
                    if d_resp.status == 200:
                        dns_info = await d_resp.json()
                        dnssec_enabled = bool(dns_info.get("dnssec_enabled", False))
                        ipv6_disabled = bool(dns_info.get("disable_ipv6", False))
                        upstreams = dns_info.get("upstream_dns") or []
                        recursive_upstream = any(
                            "127.0.0.1:5335" in str(u) or "::1" in str(u) or "unbound" in str(u).lower()
                            for u in upstreams
                        )
            except Exception as e:
                logger.warning(f"Audit could not query AdGuard DNS health: {type(e).__name__}: {e}")
                # If AdGuard connection fails, report degraded
                dns_healthy = False
                filtering_enabled = False

        return {
            "dns_healthy": dns_healthy,
            "latency_ms": latency_ms,
            "filtering_enabled": filtering_enabled,
            "rules_count": rules_count,
            "dnssec_enabled": dnssec_enabled,
            "recursive_upstream": recursive_upstream,
            "ipv6_disabled": ipv6_disabled,
        }

    def audit_l2_and_host_health(
        self,
        arp_path: str = "/proc/net/arp",
        loadavg_path: str = "/proc/loadavg",
        meminfo_path: str = "/proc/meminfo",
        route_path: str = "/proc/net/route",
    ) -> Dict[str, Any]:
        """Inspects local Linux ARP table for gateway spoofing / silent LAN nodes and host CPU/RAM pressure."""
        arp_devices: List[Dict[str, str]] = []
        mac_to_ips: Dict[str, Set[str]] = defaultdict(set)
        gateway_ip = ""
        gateway_mac = ""
        spoof_alerts: List[str] = []

        default_gw = read_default_gateway(route_path)
        arp_file = Path(arp_path)
        if arp_file.is_file():
            try:
                for line in arp_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 6:
                        continue
                    ip_addr, hw_mac, dev_iface = parts[0].strip(), parts[3].strip().upper(), parts[5].strip()
                    if dev_iface.startswith(("docker", "br-", "veth", "lo")) or hw_mac in ("", "00:00:00:00:00:00"):
                        continue
                    try:
                        parsed = ipaddress.ip_address(ip_addr)
                        if not parsed.is_private:
                            continue
                    except ValueError:
                        continue
                    arp_devices.append({"ip": ip_addr, "mac": hw_mac, "iface": dev_iface})
                    mac_to_ips[hw_mac].add(ip_addr)
            except Exception as exc:
                logger.debug(f"Could not read ARP table {arp_path}: {exc}")

        # Prefer the real default route; fall back to the common ".1" convention
        arp_by_ip = {d["ip"]: d["mac"] for d in arp_devices}
        if default_gw and default_gw in arp_by_ip:
            gateway_ip, gateway_mac = default_gw, arp_by_ip[default_gw]
        else:
            for d in arp_devices:
                if d["ip"].endswith(".1"):
                    gateway_ip, gateway_mac = d["ip"], d["mac"]
                    break

        if gateway_ip and gateway_mac:
            prev_gw_mac = self.storage.get_checkpoint("gateway_mac_baseline")
            if not prev_gw_mac:
                self.storage.set_checkpoint("gateway_mac_baseline", gateway_mac)
            elif prev_gw_mac != gateway_mac:
                spoof_alerts.append(
                    f"Cambio MAC rilevato sul gateway {gateway_ip}: {prev_gw_mac} -> {gateway_mac} (possibile ARP spoofing)"
                )

            for mac, ips in mac_to_ips.items():
                if len(ips) > 1 and gateway_ip in ips:
                    spoof_alerts.append(
                        f"Conflitto ARP sul MAC {mac} condiviso tra gateway {gateway_ip} e {', '.join(sorted(ips - {gateway_ip}))}"
                    )

        host_metrics: Dict[str, Any] = {}
        load_file = Path(loadavg_path)
        if load_file.is_file():
            try:
                parts = load_file.read_text(encoding="utf-8", errors="ignore").split()
                if len(parts) >= 2:
                    host_metrics["load_1m"] = round(float(parts[0]), 2)
                    host_metrics["load_5m"] = round(float(parts[1]), 2)
            except Exception:
                pass

        mem_file = Path(meminfo_path)
        if mem_file.is_file():
            try:
                mem_vals: Dict[str, int] = {}
                for line in mem_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if ":" in line:
                        k, rest = line.split(":", 1)
                        nums = rest.strip().split()
                        if nums and nums[0].isdigit():
                            mem_vals[k.strip()] = int(nums[0])
                total_kb = mem_vals.get("MemTotal", 0)
                avail_kb = mem_vals.get("MemAvailable", mem_vals.get("MemFree", 0))
                if total_kb > 0:
                    used_pct = round(((total_kb - avail_kb) / total_kb) * 100.0, 1)
                    host_metrics["mem_total_mb"] = round(total_kb / 1024)
                    host_metrics["mem_available_mb"] = round(avail_kb / 1024)
                    host_metrics["mem_used_pct"] = used_pct
            except Exception:
                pass

        return {
            "arp_table": arp_devices,
            "l2_arp": {
                "arp_devices": len(arp_devices),
                "gateway_ip": gateway_ip,
                "gateway_mac": gateway_mac,
                "spoof_alerts": spoof_alerts,
            },
            "host_metrics": host_metrics,
        }

    async def run_audit(
        self,
        session: Optional[aiohttp.ClientSession] = None,
        check_ports: bool = True,
    ) -> Dict[str, Any]:
        """
        Executes complete on-demand security audit across all 4 defense vectors,
        computes Network Health Score (0-100), and produces actionable recommendations.
        """
        start_time = datetime.datetime.now(datetime.timezone.utc).isoformat()

        # Step 1: Device Discovery & Wi-Fi Inventory Audit
        device_audit = await self.audit_devices(session)

        # Step 2: Vulnerability Exposure & Port Probe
        vuln_audit = await self.audit_vulnerabilities(
            device_audit["devices"], check_ports=check_ports
        )

        # Step 3: Threat Backtracking & Querylog Inspection
        threat_audit = await self.audit_threat_backtracking(session)

        # Step 4: DNS Resolver Health & Integrity Test
        dns_audit = await self.audit_dns_health(session)

        # Step 4.5: Layer-2 ARP Spoofing & Host Resource Telemetry
        # Step 4.2: Are Sentinel's own block/quarantine rules actually enforced by AdGuard?
        rules_audit = await self.audit_rule_enforcement()
        ineffective_rules = list(rules_audit.get("ineffective") or [])

        l2_host = self.audit_l2_and_host_health()
        l2_arp = l2_host.get("l2_arp", {})
        host_metrics = l2_host.get("host_metrics", {})

        # Step 4.6: LAN hosts that never use AdGuard (invisible to Sentinel and unprotected)
        dns_coverage = await self.audit_dns_coverage(
            session, l2_host.get("arp_table") or [], l2_arp.get("gateway_ip", "")
        )
        invisible_hosts = dns_coverage.get("invisible") or []

        # Step 5: Compute Network Health Score (0 - 100)
        score = 100

        # Penalties:
        # - CRITICAL open ports: -15 each (max -30)
        crit_ports = sum(
            1 for e in vuln_audit["exposures"] if e.get("severity") == "CRITICAL"
        )
        score -= min(crit_ports * 15, 30)

        # - WARNING exposures (UPnP, open RTSP): -8 each (max -24)
        warn_ports = sum(
            1 for e in vuln_audit["exposures"] if e.get("severity") == "WARNING"
        )
        score -= min(warn_ports * 8, 24)

        # - Threat queries found in backtracking: -15 each (max -45)
        score -= min(threat_audit["threats_found"] * 15, 45)

        # - Pending unapproved devices in quarantine: -5 each (max -15)
        score -= min(device_audit["pending_count"] * 5, 15)

        # - DNS unhealthy or filtering disabled: -25
        if not dns_audit["dns_healthy"] or not dns_audit["filtering_enabled"]:
            score -= 25

        # - Sentinel rules written but not enforced (false sense of protection): -20
        if ineffective_rules:
            score -= 20

        # - ARP spoofing detected on gateway: -25
        if l2_arp.get("spoof_alerts"):
            score -= 25

        score = max(0, min(100, score))

        # Health status designation
        if score >= 90:
            status_text = "MASSIMA SICUREZZA"
            status_badge = "EXCELLENT"
            status_color = "#10b981"  # Emerald
        elif score >= 75:
            status_text = "BUONO - NESSUN RISCHIO CRITICO"
            status_badge = "GOOD"
            status_color = "#3b82f6"  # Blue
        elif score >= 50:
            status_text = "ATTENZIONE RICHIESTA"
            status_badge = "WARNING"
            status_color = "#f59e0b"  # Amber
        else:
            status_text = "RETE VULNERABILE"
            status_badge = "CRITICAL"
            status_color = "#f43f5e"  # Rose

        # Actionable recommendations
        recommendations = []
        if vuln_audit.get("upnp_detected"):
            recommendations.append(
                "⚠️ Servizio UPnP rilevato: consigliato disabilitare UPnP sul router principale per impedire alle telecamere IoT di aprire porte su Internet."
            )

        if crit_ports > 0:
            recommendations.append(
                "🚨 Porta Telnet (23) aperta rilevata: isolare immediatamente il dispositivo coinvolto per prevenire infezioni da botnet IoT."
            )

        if warn_ports > 0 and not vuln_audit.get("upnp_detected"):
            recommendations.append(
                "⚠️ Porte streaming non cifrate (RTSP 554) attive: verificare che le telecamere siano isolate su una VLAN IoT dedicata."
            )

        if device_audit["pending_count"] > 0:
            recommendations.append(
                f"🔔 {device_audit['pending_count']} nuovo dispositivo è in attesa di approvazione Zero-Trust nella console."
            )

        if threat_audit["threats_found"] > 0:
            recommendations.append(
                f"🚫 Rilevate {threat_audit['threats_found']} comunicazioni verso tracker o domini sospetti nello storico recente: esaminare le regole di blocco."
            )

        if not dns_audit["dns_healthy"]:
            recommendations.append(
                "🚨 Il resolver DNS locale non risponde regolarmente: verificare lo stato del demone AdGuard Home."
            )

        if dns_audit.get("dnssec_enabled") is False:
            recommendations.append(
                "🔐 DNSSEC disabilitato su AdGuard Home: consigliato attivarlo per proteggere le risposte DNS da spoofing."
            )

        doh_bypasses = [
            q for q in threat_audit.get("flagged_queries", []) if q.get("type") == "DOH_BYPASS_ATTEMPT"
        ]
        if doh_bypasses:
            recommendations.append(
                f"🛡️ Rilevati {len(doh_bypasses)} tentativi di bypass via DoH pubblico ({doh_bypasses[0]['domain']}): consigliato bloccare la lista HaGeZi Encrypted DNS e la porta 53 in uscita sul router."
            )

        if invisible_hosts:
            names = ", ".join(f"{h['name']} ({h['ip']})" if h["name"] != h["ip"] else h["ip"] for h in invisible_hosts[:5])
            recommendations.append(
                f"👻 {len(invisible_hosts)} dispositivi online non hanno mai usato AdGuard ({names}): usano un altro DNS "
                "e sfuggono a blocchi e avvisi. Verifica che il DHCP del router distribuisca il DNS di Sentinel, "
                "disattiva il 'DNS privato' su Android e blocca DNS (53) e DoT (853) in uscita sul router se possibile."
            )

        if ineffective_rules:
            recommendations.append(
                f"🚨 {len(ineffective_rules)} regole di blocco Sentinel NON sono applicate da AdGuard "
                f"(es. {ineffective_rules[0]}): probabile allowlist che le scavalca."
            )

        for arp_msg in l2_arp.get("spoof_alerts", []):
            recommendations.append(f"🚨 Layer-2 ARP: {arp_msg}")

        if host_metrics.get("mem_used_pct", 0) >= 92.0 or host_metrics.get("load_1m", 0) >= 8.0:
            recommendations.append(
                f"⚠️ Sovraccarico risorse host rilevato (Load {host_metrics.get('load_1m')}, RAM {host_metrics.get('mem_used_pct')}%)."
            )

        if not recommendations:
            recommendations.append(
                "✅ Nessuna porta critica aperta, nessuna query sospetta nello storico recente e "
                + (
                    f"tutte le {rules_audit['checked']} regole di blocco Sentinel risultano applicate da AdGuard."
                    if rules_audit.get("checked")
                    else "nessuna regola di blocco Sentinel da verificare."
                )
            )

        report = {
            "timestamp": start_time,
            "health_score": score,
            "status_text": status_text,
            "status_badge": status_badge,
            "status_color": status_color,
            "devices_audit": device_audit,
            "vulnerabilities_audit": vuln_audit,
            "threats_audit": threat_audit,
            "dns_audit": dns_audit,
            "l2_arp": l2_arp,
            "rules_audit": rules_audit,
            "dns_coverage": dns_coverage,
            "host_metrics": host_metrics,
            "recommendations": recommendations,
        }

        # Save to database
        self.storage.save_audit_report(
            health_score=score,
            devices_scanned=device_audit["total_devices"],
            open_ports=vuln_audit["open_ports_count"],
            threats_found=threat_audit["threats_found"],
            dns_healthy=dns_audit["dns_healthy"],
            report=report,
        )

        return report


class SecurityAuditWorker:
    """
    Scheduled background security audit agent.
    Periodically executes NetworkAuditEngine.run_audit(), stores the report,
    and notifies Home Assistant only when security degrades or critical issues appear.
    """

    def __init__(
        self,
        settings: Settings,
        storage: StorageEngine,
        audit_engine: NetworkAuditEngine,
        dispatcher: Any,
    ):
        self.settings = settings
        self.storage = storage
        self.audit_engine = audit_engine
        self.dispatcher = dispatcher
        self._running = False
        self.runs_count = 0
        self.last_run_at: Optional[str] = None
        self.last_health_score: Optional[int] = None

    async def run_once(self) -> Dict[str, Any]:
        """Executes a single scheduled security audit cycle and sends deduplicated alerts if needed."""
        session = await self.dispatcher.get_session()
        check_ports = bool(getattr(self.settings.audit, "check_ports", True))
        report = await self.audit_engine.run_audit(session=session, check_ports=check_ports)

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        score = int(report.get("health_score", 0))
        self.runs_count += 1
        self.last_run_at = now_iso
        self.last_health_score = score
        self.storage.set_checkpoint("last_audit_run", now_iso)

        vuln_audit = report.get("vulnerabilities_audit", {})
        exposures = vuln_audit.get("exposures", [])
        crit_ports = sum(1 for e in exposures if e.get("severity") == "CRITICAL")
        threat_audit = report.get("threats_audit", {})
        threats_found = int(threat_audit.get("threats_found", 0))
        dns_audit = report.get("dns_audit", {})
        dns_ok = bool(dns_audit.get("dns_healthy", True)) and bool(dns_audit.get("filtering_enabled", True))

        threshold = int(getattr(self.settings.audit, "alert_score_threshold", 75))
        cooldown_sec = int(getattr(self.settings.audit, "alert_cooldown_sec", 21600))

        spoof_alerts = (report.get("l2_arp") or {}).get("spoof_alerts") or []
        # ARP spoofing costs exactly 25 points (100 -> 75), which alone never crossed the "< 75" threshold:
        # it must always alert on its own.
        ineffective_rules = (report.get("rules_audit") or {}).get("ineffective") or []
        should_alert = (
            (score < threshold) or (crit_ports > 0) or (not dns_ok) or bool(spoof_alerts) or bool(ineffective_rules)
        )
        logger.info(
            f"Scheduled Security Audit complete: score={score}/100 ({report.get('status_badge')}), "
            f"open_ports={vuln_audit.get('open_ports_count', 0)}, threats={threats_found}, dns_ok={dns_ok}"
        )

        if should_alert:
            status_badge = report.get("status_badge", "WARNING")
            cooldown_key = (
                f"audit_alert:{status_badge}:{crit_ports}:{threats_found}:{int(dns_ok)}:"
                f"{len(spoof_alerts)}:{len(ineffective_rules)}"
            )
            if not self.storage.is_in_cooldown(cooldown_key, "GLOBAL"):
                recs = report.get("recommendations") or []
                top_rec = recs[0] if recs else "Verificare la console Sentinel."
                title = f"🛡️ Sentinel Audit: Score {score}/100 ({status_badge})"
                msg = (
                    f"{top_rec}\n\n"
                    f"• Porte critiche: {crit_ports}\n"
                    f"• Minacce DNS recenti: {threats_found}\n"
                    f"• DNS sano: {'Sì' if dns_ok else 'No'}\n"
                    f"• Regole Sentinel non applicate: {len(ineffective_rules)}"
                )
                md = (
                    f"### 🛡️ Audit Periodico di Sicurezza Sentinel\n\n"
                    f"* **Health Score:** `{score}/100` (`{status_badge}`)\n"
                    f"* **Porte Critiche Aperte:** `{crit_ports}`\n"
                    f"* **Minacce / Anomalie DNS:** `{threats_found}`\n"
                    f"* **Resolver DNS & Filtri:** `{'Attivi' if dns_ok else 'Degradati'}`\n\n"
                    f"**Azione consigliata:** {top_rec}"
                )
                sent = await self.dispatcher.send_security_alert(
                    title=title,
                    message=msg,
                    markdown_message=md,
                    tag="sentinel-security-audit",
                    notification_id="sentinel_security_audit",
                )
                if sent:
                    self.storage.set_cooldown(
                        cooldown_key,
                        "GLOBAL",
                        duration_seconds=cooldown_sec,
                        reason="SCHEDULED_AUDIT_ALERT",
                    )

        return report

    async def run(self):
        self._running = True
        interval = max(60, int(getattr(self.settings.audit, "interval_sec", 21600)))
        startup_delay = max(0, int(getattr(self.settings.audit, "startup_delay_sec", 45)))
        logger.info(f"Starting SecurityAuditWorker (interval={interval}s, startup_delay={startup_delay}s)...")

        if startup_delay > 0:
            try:
                await asyncio.sleep(startup_delay)
            except asyncio.CancelledError:
                return

        while self._running:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in SecurityAuditWorker cycle: {e}")

            try:
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                break
