import asyncio
import base64
import logging
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Set, Tuple, Any
import aiohttp
from src.config import Settings

logger = logging.getLogger("sentinel.device_resolver")
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


def _normalize_mac(mac: Optional[str]) -> str:
    if not mac:
        return ""
    cleaned = mac.strip().upper().replace("-", ":")
    if not _MAC_RE.match(cleaned) or cleaned == "00:00:00:00:00:00":
        return ""
    return cleaned


def _read_arp_mac_table(arp_path: str = "/proc/net/arp") -> Dict[str, str]:
    """Reads Linux ARP cache (/proc/net/arp) returning {ip: MAC} for resolved hosts."""
    mapping: Dict[str, str] = {}
    path = Path(arp_path)
    if not path.is_file():
        return mapping
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 4:
                ip_addr = parts[0].strip()
                mac = _normalize_mac(parts[3])
                if ip_addr and mac:
                    mapping[ip_addr] = mac
    except Exception:
        pass
    return mapping

DEVICE_KEYWORDS = [
    # Budget Android TV Box / AOSP Clones (Peachpit / Badbox botnet targets)
    (["tvbox", "tv-box", "t95", "x96", "allwinner", "amlogic", "rockchip", "transsion", "tecno", "infinix", "cubot", "oukitel", "doogee"], "📦", "BUDGET_AOSP_DEVICE"),
    # TVs & Streaming
    (["tv", "samsung", "tizen", "lg", "webos", "sony", "bravia", "appletv", "apple-tv", "chromecast", "firetv", "roku", "shield"], "📺", "SMART_TV"),
    # Connected Vehicles (Tesla, BMW, Mercedes, VAG, Stellantis, Toyota)
    (["tesla", "bmw", "audi", "mercedes", "volkswagen", "vw", "stellantis", "uconnect", "fiat", "toyota", "hyundai", "kia", "weconnect", "car-wifi", "connected-car"], "🚗", "CONNECTED_CAR"),
    # Smart Toys & Connected Wearables for Children
    (["toy", "kidswatch", "smartwatch-kid", "imoo", "xplora", "vtech"], "🧸", "SMART_TOY"),
    # Kids & Youth Devices (Tablets, Study, School laptops)
    (["kid", "kids", "teen", "bambino", "scuola", "school", "classroom", "fire-kids", "kurio"], "🧒", "YOUTH_DEVICE"),
    # Mobile & Tablets
    (["iphone", "ipad", "android", "galaxy", "pixel", "xiaomi", "redmi", "poco", "oppo", "huawei", "oneplus", "realme", "motorola", "phone", "tablet", "tab"], "📱", "MOBILE"),
    # Gaming Consoles (Nintendo Switch, PS5, Xbox, Steam Deck)
    (["switch", "nintendo", "playstation", "ps5", "ps4", "ps3", "xbox", "steamdeck", "steam-deck"], "🎮", "GAMING_CONSOLE"),
    # Robot Vacuums (Roborock, Dreame, Ecovacs, Roomba)
    (["roborock", "dreame", "ecovacs", "deebot", "roomba", "irobot", "mova", "valetudo", "vacuum"], "🧹", "VACUUM_ROBOT"),
    # Smart Kitchen Appliances & Connected White Goods (Air Fryers, Smart Fridges, Multicookers, Ovens)
    (["airfryer", "air-fryer", "friggitrice", "multicooker", "bimby", "thermomix", "mambo", "cecotec", "cosori", "aigostar", "fridge", "refrigerator", "smartfridge", "oven", "coffee", "nespresso", "delonghi", "midea", "whirlpool"], "🍳", "SMART_APPLIANCE"),
    # Large Laundry & Cleaning Appliances (Washing Machines, Dryers, Dishwashers)
    (["lavatrice", "asciugatrice", "washer", "dryer", "dishwasher", "lavastoviglie", "hon", "candy", "hoover"], "🧺", "WASHING_APPLIANCE"),
    # Climate, Heat Pumps & HVAC (MELCloud, Mitsubishi, Daikin, Tado, Netatmo)
    (["melcloud", "mitsubishi", "clima", "aircon", "heatpump", "daikin", "tado", "netatmo"], "❄️", "SMART_APPLIANCE"),
    # IP Cameras & Video Doorbells (Reolink, Ring, Tapo, V380, Xiongmai, Yi, Imou)
    (["camera", "cam", "webcam", "reolink", "ring", "blink", "arlo", "eufy", "nest", "tapo", "v380", "xiongmai", "imou", "ezviz", "yi-camera", "cctv", "dahua", "hikvision"], "📷", "IP_CAMERA"),
    # Smart Plugs & Relays (Shelly, Sonoff, Gosund, Meross)
    (["smartplug", "smart-plug", "plug", "relay", "sonoff", "shelly", "tasmota", "gosund", "meross", "blitzwolf"], "🔌", "SMART_PLUG"),
    # Smart Home Hubs & IoT (Tuya, Hue, Alexa, Smart Things)
    (["tuya", "hue", "philips", "echo", "alexa", "homepod", "esp32", "esp8266"], "💡", "IOT"),
    # Computers & Laptops
    (["macbook", "imac", "mac", "pc", "laptop", "desktop", "thinkpad", "dell", "windows", "linux", "workstation"], "💻", "COMPUTER"),
    # 3D Printers & Maker Lab (Bambu Lab, Prusa, Voron, Klipper)
    (["bambu", "bambulab", "x1c", "p1s", "p1p", "a1-mini", "prusa", "creality", "ender", "voron", "klipper", "octoprint", "elegoo"], "🖨️", "3D_PRINTER"),
    # Standard Paper Printers (Inkjet / Tank / Multifunction)
    (["printer", "epson", "ecotank", "hp", "smarttank", "smart-tank", "canon", "megatank", "pixma", "maxify", "brother", "lexmark", "xerox", "ricoh", "kyocera", "pantum"], "🖨️", "PRINTER"),
]

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_PHONE_MODEL_KEYWORDS = ("galaxy", "iphone", "xperia", "pixel", "redmi")
# Short keywords that are legitimately glued to other words in hostnames ("AppleTV", "GarageCam", "UmbertoPC")
_SUFFIX_OK_SHORT_KEYWORDS = {"tv", "cam", "pc"}


def _keyword_matches(kw: str, lower: str, tokens: list) -> bool:
    """
    Long keywords match as substrings. Keywords of 3 chars or less must match a whole token
    (optionally followed by digits, e.g. "ps5"/"lg32"), otherwise "hp" would match "iphone",
    "lg" "bulgaria" and "hon" "python".
    """
    if len(kw) > 3:
        return kw in lower
    for tok in tokens:
        if tok == kw or (tok.startswith(kw) and tok[len(kw):].isdigit()):
            return True
        if kw in _SUFFIX_OK_SHORT_KEYWORDS and tok.endswith(kw) and len(tok) > len(kw) + 2:
            return True
    return False


@dataclass
class DeviceInfo:
    ip: str
    name: str
    icon: str
    device_type: str
    display_name: str
    mac: str = ""
    is_known_static: bool = False

class DeviceResolver:
    """
    Enriches raw client IP addresses with friendly device names, MACs, and contextual icons.
    1. Queries AdGuard Home /control/clients (configured clients + DHCP auto-clients).
    2. Reads local Linux ARP table (/proc/net/arp) for stable MAC identification.
    3. Falls back to reverse DNS PTR lookup if unlabelled.
    4. Categorizes devices (Smart TV, Mobile, IoT, Computer) to render rich push notifications.
    """
    def __init__(self, settings: Settings, ttl_sec: int = 1800, storage: Optional[Any] = None):
        self.settings = settings
        self.ttl_sec = ttl_sec
        self.storage = storage
        # Cache: ip -> (DeviceInfo, timestamp)
        self._cache: Dict[str, Tuple[DeviceInfo, float]] = {}
        self._last_adguard_fetch = 0.0
        self._adguard_clients: Dict[str, str] = {}  # ip -> client name
        self._adguard_static_ips: Set[str] = set()
        self._adguard_macs: Dict[str, str] = {}     # ip -> MAC
        self._arp_cache: Dict[str, str] = {}
        self._last_arp_fetch = 0.0

    def get_mac(self, client_ip: str) -> str:
        """Returns the MAC currently holding this IP: the live ARP table first (it follows DHCP
        reassignments), then AdGuard clients (whose MACs may be configured, not observed)."""
        now = time.time()
        if (now - self._last_arp_fetch) > 30.0:
            self._arp_cache = _read_arp_mac_table()
            self._last_arp_fetch = now
        return self._arp_cache.get(client_ip, "") or self._adguard_macs.get(client_ip, "")

    def categorize_device(self, name_or_hostname: str) -> Tuple[str, str]:
        """Categorizes a device based on its name and returns (icon, device_type)."""
        lower = (name_or_hostname or "").lower()
        tokens = [t for t in _TOKEN_SPLIT_RE.split(lower) if t]
        for keywords, icon, dev_type in DEVICE_KEYWORDS:
            if any(_keyword_matches(kw, lower, tokens) for kw in keywords):
                # Brand words shared by TVs and phones ("samsung", "sony"): a phone model name wins
                if dev_type == "SMART_TV" and "tv" not in tokens and any(
                    _keyword_matches(kw, lower, tokens) for kw in _PHONE_MODEL_KEYWORDS
                ):
                    return "📱", "MOBILE"
                return icon, dev_type
        return "🔌", "DEVICE"

    async def _fetch_adguard_clients(self, session: aiohttp.ClientSession):
        """Fetches clients and auto_clients from AdGuard Home REST API."""
        now = time.time()
        if (now - self._last_adguard_fetch) < self.ttl_sec and self._adguard_clients:
            return

        base_url = self.settings.adguard.base_url
        creds = f"{self.settings.adguard.username}:{self.settings.adguard.password}".encode("utf-8")
        auth_header = f"Basic {base64.b64encode(creds).decode('ascii')}"
        headers = {"Authorization": auth_header}

        try:
            url = f"{base_url}/control/clients"
            async with session.get(url, headers=headers, timeout=5.0) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    mapping: Dict[str, str] = {}
                    static_ips: Set[str] = set()
                    mac_mapping: Dict[str, str] = {}

                    # 1. Configured static clients
                    for client in (data.get("clients") or []):
                        name = client.get("name", "").strip()
                        cids = [str(cid).strip() for cid in (client.get("ids") or []) if cid]
                        client_macs = [_normalize_mac(cid) for cid in cids if _normalize_mac(cid)]
                        client_ips = [cid for cid in cids if not _normalize_mac(cid)]
                        for cip in client_ips:
                            if name:
                                mapping[cip] = name
                            static_ips.add(cip)
                            if client_macs:
                                mac_mapping[cip] = client_macs[0]

                    # 2. Auto-discovered DHCP/ARP clients
                    for auto_client in (data.get("auto_clients") or []):
                        name = auto_client.get("name", "").strip()
                        ip = auto_client.get("ip", "").strip()
                        mac = _normalize_mac(auto_client.get("mac"))
                        if name and ip and ip not in mapping:
                            mapping[ip] = name
                        if mac and ip and ip not in mac_mapping:
                            mac_mapping[ip] = mac

                    changed = mapping != self._adguard_clients
                    self._adguard_clients = mapping
                    self._adguard_static_ips = static_ips
                    self._adguard_macs = mac_mapping
                    self._last_adguard_fetch = now
                    # Refreshed every TTL: only log at INFO when the label set actually changes
                    log = logger.info if changed else logger.debug
                    log(f"Loaded {len(self._adguard_clients)} client device labels from AdGuard Home.")
                else:
                    logger.warning(f"AdGuard /control/clients returned HTTP {resp.status}")
        except Exception as e:
            logger.warning(f"Failed to query AdGuard Home clients: {e}")

    async def _reverse_ptr_lookup(self, ip: str) -> Optional[str]:
        """Performs non-blocking reverse DNS PTR lookup on local network with 1.5s timeout."""
        loop = asyncio.get_running_loop()
        try:
            name, _ = await asyncio.wait_for(
                loop.run_in_executor(None, socket.getnameinfo, (ip, 0), 0),
                timeout=1.5
            )
            if name and name != ip:
                return name
        except Exception:
            pass
        return None

    async def resolve(self, client_ip: str, session: Optional[aiohttp.ClientSession] = None) -> DeviceInfo:
        """
        Resolves a client IP into a DeviceInfo object with icon, friendly name, MAC, and display text.
        """
        now = time.time()
        if client_ip in self._cache:
            device, cached_at = self._cache[client_ip]
            if (now - cached_at) < self.ttl_sec:
                return device

        # Fetch AdGuard clients mapping if session provided
        if session:
            await self._fetch_adguard_clients(session)

        resolved_mac = self.get_mac(client_ip)
        is_static = client_ip in self._adguard_static_ips

        # 0. Check persistent database first if storage engine is present
        if self.storage and hasattr(self.storage, "get_device"):
            try:
                stored = self.storage.get_device(client_ip)
                stored_mac = _normalize_mac((stored or {}).get("mac"))
                ip_reassigned = bool(stored_mac and resolved_mac and stored_mac != _normalize_mac(resolved_mac))
                if stored and stored.get("hostname") and stored["hostname"] != client_ip and not ip_reassigned:
                    stored_mac = stored_mac or resolved_mac
                    device = DeviceInfo(
                        ip=client_ip,
                        name=stored["hostname"],
                        icon=stored.get("icon", "🔌"),
                        device_type=stored.get("category", "DEVICE"),
                        display_name=f"{stored.get('icon', '🔌')} {stored['hostname']} ({client_ip})",
                        mac=stored_mac,
                        is_known_static=is_static,
                    )
                    self._cache[client_ip] = (device, now)
                    return device
            except Exception:
                pass

        # 1. Look in AdGuard Home clients
        friendly_name = self._adguard_clients.get(client_ip)

        # 2. If not found, try reverse PTR lookup
        if not friendly_name:
            friendly_name = await self._reverse_ptr_lookup(client_ip)

        # 3. Fallback to IP if still unnamed
        if not friendly_name or friendly_name.strip() == "":
            name = client_ip
            icon = "🔌"
            dev_type = "DEVICE"
            display = f"{icon} Dispositivo ({client_ip})"
        else:
            name = friendly_name.strip()
            icon, dev_type = self.categorize_device(name)
            display = f"{icon} {name} ({client_ip})"

        device = DeviceInfo(
            ip=client_ip,
            name=name,
            icon=icon,
            device_type=dev_type,
            display_name=display,
            mac=resolved_mac,
            is_known_static=is_static,
        )

        self._cache[client_ip] = (device, now)
        return device
