"""
Crypto Vault & Financial Shield (Privacy-Preserving Architecture)
================================================================
Protects Web3 users, high-value crypto portfolios, and fintech accounts
from:
1. RPC Tampering / Poisoning: hijacking blockchain RPC calls to siphon funds.
2. Wallet Drainers & Malicious dApp Clones: typosquatting and homograph phishing.
3. IDN Punycode Homograph attacks on financial platforms.
4. Pluggable Custom Vault: dynamically loads private, user-defined brands
   (RWA platforms, private hardware wallets, personal neobanks) from an uncommitted
   local configuration file without leaking portfolio affiliations to public git.
"""

import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import yaml
except ImportError:
    yaml = None  # Fallback gracefully if yaml is not installed

@dataclass
class CryptoThreatMatch:
    domain: str
    target_brand: str
    threat_type: str  # "WALLET_DRAINER", "RPC_POISONING", "DAPP_CLONE", "HOMOGRAPH_PUNYCODE"
    risk_score: float
    description: str

# ------------------------------------------------------------------------------
# 1. Default Public Protected Brands (Compiled from SSOT spec/brands.json)
# ------------------------------------------------------------------------------
_FALLBACK_PROTECTED_CRYPTO_BRANDS: Dict[str, Dict] = {
    "metamask": {
        "displayName": "MetaMask",
        "officialDomains": ["metamask.io", "metamask.zendesk.com", "metamask.github.io"],
        "keywords": ["metamask"]
    },
    "phantom": {
        "displayName": "Phantom Wallet",
        "officialDomains": ["phantom.app", "phantom.com"],
        "keywords": ["phantom-wallet", "phantomapp"]
    },
    "rabby": {
        "displayName": "Rabby Wallet",
        "officialDomains": ["rabby.io"],
        "keywords": ["rabby-wallet"]
    },
    "uniswap": {
        "displayName": "Uniswap",
        "officialDomains": ["uniswap.org", "app.uniswap.org"],
        "keywords": ["uniswap"]
    },
    "curve": {
        "displayName": "Curve Finance",
        "officialDomains": ["curve.fi"],
        "keywords": ["curvefi", "curve-fi"]
    },
    "aave": {
        "displayName": "Aave",
        "officialDomains": ["aave.com", "app.aave.com"],
        "keywords": ["aave-app", "aave-finance"]
    },
    "lido": {
        "displayName": "Lido Finance",
        "officialDomains": ["lido.fi", "stake.lido.fi"],
        "keywords": ["lido-fi", "lido-stake"]
    },
    "opensea": {
        "displayName": "OpenSea",
        "officialDomains": ["opensea.io"],
        "keywords": ["opensea"]
    },
    "blur": {
        "displayName": "Blur.io",
        "officialDomains": ["blur.io"],
        "keywords": ["blur-market", "blur-nft"]
    },
    "binance": {
        "displayName": "Binance",
        "officialDomains": ["binance.com", "binance.je", "binance.us"],
        "keywords": ["binance"]
    },
    "coinbase": {
        "displayName": "Coinbase",
        "officialDomains": ["coinbase.com", "pro.coinbase.com"],
        "keywords": ["coinbase"]
    },
    "kraken": {
        "displayName": "Kraken",
        "officialDomains": ["kraken.com"],
        "keywords": ["kraken-exchange"]
    },
    "ledger": {
        "displayName": "Ledger",
        "officialDomains": ["ledger.com", "support.ledger.com"],
        "keywords": ["ledger-live", "ledgerlive", "ledger-support"]
    },
    "trezor": {
        "displayName": "Trezor",
        "officialDomains": ["trezor.io", "suite.trezor.io"],
        "keywords": ["trezor-suite", "trezorsuite"]
    }
}

# ------------------------------------------------------------------------------
# 2. Verified Official RPC Endpoints (Must NEVER be blocked)
# ------------------------------------------------------------------------------
DEFAULT_OFFICIAL_RPC_ENDPOINTS: Set[str] = {
    "mainnet.infura.io",
    "eth.llamarpc.com",
    "rpc.ankr.com",
    "cloudflare-eth.com",
    "ethereum-rpc.publicnode.com",
    "api.mainnet-beta.solana.com",
    "solana-api.projectserum.com",
    "rpc.helius.xyz",
    "polygon-rpc.com",
    "rpc-mainnet.matic.network",
    "arb1.arbitrum.io",
    "mainnet.optimism.io",
    "bsc-dataseed.binance.org"
}

# ------------------------------------------------------------------------------
# 2b. Essential Transaction Infrastructure (2FA Push, WebAuthn caBLE, WalletConnect)
# Must NEVER be blocked by any filter to prevent authentication lockout or hangs
# ------------------------------------------------------------------------------
DEFAULT_ESSENTIAL_TRANSACTION_INFRASTRUCTURE: Set[str] = {
    # Apple APNs Push (2FA bank approvals)
    "courier.push.apple.com",
    "push.apple.com",
    "identity.apple.com",
    # Google FCM Push (Android 2FA bank approvals)
    "fcm.googleapis.com",
    "mtalk.google.com",
    # WebAuthn / FIDO2 caBLE cross-device rendezvous
    "cable.auth.com",
    # WalletConnect v2 relay bridges
    "relay.walletconnect.com",
    "relay.walletconnect.org",
    # Flashbots MEV & Private Mempool
    "rpc.flashbots.net"
}

# ------------------------------------------------------------------------------
# 3. Known signature patterns of automated wallet drainers & phishing kits
# ------------------------------------------------------------------------------
_FALLBACK_DRAINER_REGEX_PATTERNS: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(r"(^|[-_0-9\.])(claim[-_]?airdrop|airdrop[-_]?claim)([-_0-9\.]|$)", re.I), "WALLET_DRAINER", "Finto airdrop per autorizzare lo svuotamento del wallet."),
    (re.compile(r"(^|[-_0-9\.])(connect[-_]?wallet|sync[-_]?wallet|rectify[-_]?wallet)([-_0-9\.]|$)", re.I), "WALLET_DRAINER", "Phishing kit di 'rettifica' o 'connessione' wallet."),
    (re.compile(r"(^|[-_0-9\.])(claim[-_]?reward|token[-_]?reward|presale[-_]?token)([-_0-9\.]|$)", re.I), "WALLET_DRAINER", "Esca per minting o presale malevola."),
    (re.compile(r"(^|[-_0-9\.])(ledger[-_]?live[-_]?update|trezor[-_]?firmware|hardware[-_]?wallet[-_]?backup|seed[-_]?phrase[-_]?backup)([-_0-9\.]|$)", re.I), "WALLET_DRAINER", "Falso aggiornamento firmware o backup per estorsione di chiavi o seed phrase."),
    (re.compile(r"(^|[-_0-9\.])(rwa[-_]?yield|property[-_]?token|asset[-_]?token|token[-_]?dividend)([-_0-9\.]|$)", re.I), "WALLET_DRAINER", "Phishing mirato per finto claim di dividendi o token RWA.")
]

_GENERATED_DIR = Path(__file__).resolve().parent / "generated"


def _load_ssot_brands() -> Tuple[Dict[str, Dict], Dict[str, Dict]]:
    """Loads compiled SSOT brands for core crypto protection and caregiver monitoring."""
    ssot_path = _GENERATED_DIR / "ssot_brands.json"
    if ssot_path.is_file():
        try:
            raw = json.loads(ssot_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                crypto_brands: Dict[str, Dict] = {}
                caregiver_brands: Dict[str, Dict] = {}
                for k, info in raw.items():
                    if not isinstance(info, dict):
                        continue
                    entry = {
                        "displayName": str(info.get("displayName", k)),
                        "officialDomains": [str(d).lower().strip() for d in info.get("officialDomains", [])],
                        "keywords": [str(kw).lower().strip() for kw in info.get("keywords", [k])],
                    }
                    if info.get("core_crypto"):
                        crypto_brands[k] = entry
                    else:
                        caregiver_brands[k] = entry
                if crypto_brands:
                    return crypto_brands, caregiver_brands
        except Exception:
            pass
    return dict(_FALLBACK_PROTECTED_CRYPTO_BRANDS), {}


def _load_ssot_drainers() -> List[Tuple[re.Pattern, str, str]]:
    """Loads compiled SSOT drainer regex patterns with fallback to built-in patterns."""
    ssot_path = _GENERATED_DIR / "ssot_drainers.json"
    if ssot_path.is_file():
        try:
            raw = json.loads(ssot_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                compiled: List[Tuple[re.Pattern, str, str]] = []
                for item in raw:
                    if isinstance(item, dict) and item.get("pattern"):
                        compiled.append((
                            re.compile(str(item["pattern"]), re.I),
                            str(item.get("threat_type", "WALLET_DRAINER")),
                            str(item.get("description", "Wallet drainer pattern")),
                        ))
                if compiled:
                    return compiled
        except Exception:
            pass
    return list(_FALLBACK_DRAINER_REGEX_PATTERNS)


DEFAULT_PROTECTED_CRYPTO_BRANDS, CAREGIVER_PROTECTED_BRANDS = _load_ssot_brands()
DEFAULT_DRAINER_REGEX_PATTERNS = _load_ssot_drainers()

# ------------------------------------------------------------------------------
# 4. Runtime Active State & Dynamic Custom Vault Loader
# ------------------------------------------------------------------------------
PROTECTED_CRYPTO_BRANDS: Dict[str, Dict] = dict(DEFAULT_PROTECTED_CRYPTO_BRANDS)
OFFICIAL_RPC_ENDPOINTS: Set[str] = set(DEFAULT_OFFICIAL_RPC_ENDPOINTS)
ESSENTIAL_TRANSACTION_INFRASTRUCTURE: Set[str] = set(DEFAULT_ESSENTIAL_TRANSACTION_INFRASTRUCTURE)
DRAINER_REGEX_PATTERNS: List[Tuple[re.Pattern, str, str]] = list(DEFAULT_DRAINER_REGEX_PATTERNS)
CUSTOM_WHITELIST: Set[str] = set()

_VAULT_LOADED: bool = False
_LOADED_VAULT_PATH: Optional[str] = None

def _resolve_vault_file(custom_path: Optional[str] = None) -> Optional[Path]:
    """Finds the active custom vault configuration file based on priority paths."""
    candidates = []
    if custom_path:
        candidates.append(Path(custom_path))
    
    env_path = os.getenv("SENTINEL_CUSTOM_VAULT_PATH")
    if env_path:
        candidates.append(Path(env_path))

    # Project-relative candidate paths
    candidates.extend([
        Path("data/custom_vault.yaml"),
        Path("data/custom_vault.yml"),
        Path("data/custom_vault.json"),
        Path("custom_vault.local.yaml"),
        Path("private/custom_vault.yaml"),
        Path(__file__).resolve().parent.parent / "data" / "custom_vault.yaml"
    ])

    for p in candidates:
        if p.is_file():
            return p.resolve()
    return None

def load_custom_vault(file_path: Optional[str] = None, force_reload: bool = False) -> bool:
    """
    Dynamically loads and merges private custom brands, drainer patterns, and
    official endpoints from an uncommitted local file (e.g. data/custom_vault.yaml).
    Ensures local user portfolio assets remain private and never get committed to GitHub.
    """
    global PROTECTED_CRYPTO_BRANDS, OFFICIAL_RPC_ENDPOINTS, DRAINER_REGEX_PATTERNS, CUSTOM_WHITELIST
    global _VAULT_LOADED, _LOADED_VAULT_PATH

    if _VAULT_LOADED and not force_reload and file_path is None:
        return True

    # Always reset to defaults before merging to ensure clean state
    PROTECTED_CRYPTO_BRANDS = dict(DEFAULT_PROTECTED_CRYPTO_BRANDS)
    OFFICIAL_RPC_ENDPOINTS = set(DEFAULT_OFFICIAL_RPC_ENDPOINTS)
    DRAINER_REGEX_PATTERNS = list(DEFAULT_DRAINER_REGEX_PATTERNS)
    CUSTOM_WHITELIST = set()

    vault_path = _resolve_vault_file(file_path)
    if not vault_path:
        _VAULT_LOADED = True
        _LOADED_VAULT_PATH = None
        return False

    try:
        content = vault_path.read_text(encoding="utf-8")
        data: Dict[str, Any] = {}
        if vault_path.suffix in (".yaml", ".yml") and yaml is not None:
            data = yaml.safe_load(content) or {}
        elif vault_path.suffix == ".json" or (yaml is None):
            import json
            data = json.loads(content) or {}

        # 1. Merge custom brands
        custom_brands = data.get("custom_brands", {})
        if isinstance(custom_brands, dict):
            for b_key, b_info in custom_brands.items():
                if isinstance(b_info, dict):
                    k = b_key.lower().strip()
                    PROTECTED_CRYPTO_BRANDS[k] = {
                        "displayName": b_info.get("displayName", b_key),
                        "officialDomains": [d.lower().strip() for d in b_info.get("officialDomains", [])],
                        "keywords": [kw.lower().strip() for kw in b_info.get("keywords", [k])]
                    }

        # 2. Merge custom drainer regex patterns
        custom_patterns = data.get("custom_drainer_patterns", [])
        if isinstance(custom_patterns, list):
            for pat_def in custom_patterns:
                if isinstance(pat_def, dict) and "pattern" in pat_def:
                    pat_str = pat_def["pattern"]
                    t_type = pat_def.get("threat_type", "WALLET_DRAINER")
                    desc = pat_def.get("description", "Custom drainer pattern")
                    try:
                        compiled = re.compile(pat_str, re.I)
                        DRAINER_REGEX_PATTERNS.append((compiled, t_type, desc))
                    except re.error:
                        pass

        # 3. Merge custom RPC endpoints
        custom_rpcs = data.get("custom_rpc_endpoints", [])
        if isinstance(custom_rpcs, list):
            for rpc in custom_rpcs:
                if isinstance(rpc, str):
                    OFFICIAL_RPC_ENDPOINTS.add(rpc.lower().strip())

        # 4. Merge custom whitelist
        custom_wl = data.get("custom_whitelist", [])
        if isinstance(custom_wl, list):
            for w in custom_wl:
                if isinstance(w, str):
                    CUSTOM_WHITELIST.add(w.lower().strip())

        _VAULT_LOADED = True
        _LOADED_VAULT_PATH = str(vault_path)
        return True
    except Exception:
        _VAULT_LOADED = True
        return False

def reset_to_defaults() -> None:
    """Resets the crypto shield state to public defaults."""
    global PROTECTED_CRYPTO_BRANDS, OFFICIAL_RPC_ENDPOINTS, ESSENTIAL_TRANSACTION_INFRASTRUCTURE
    global DRAINER_REGEX_PATTERNS, CUSTOM_WHITELIST, _VAULT_LOADED, _LOADED_VAULT_PATH
    PROTECTED_CRYPTO_BRANDS = dict(DEFAULT_PROTECTED_CRYPTO_BRANDS)
    OFFICIAL_RPC_ENDPOINTS = set(DEFAULT_OFFICIAL_RPC_ENDPOINTS)
    ESSENTIAL_TRANSACTION_INFRASTRUCTURE = set(DEFAULT_ESSENTIAL_TRANSACTION_INFRASTRUCTURE)
    DRAINER_REGEX_PATTERNS = list(DEFAULT_DRAINER_REGEX_PATTERNS)
    CUSTOM_WHITELIST = set()
    _VAULT_LOADED = False
    _LOADED_VAULT_PATH = None

# Automatically attempt to load custom vault on startup
load_custom_vault()

# ------------------------------------------------------------------------------
# 5. Core Evaluation Logic (Stateless Invariant Enforcement)
# ------------------------------------------------------------------------------
def evaluate_crypto_financial_threat(hostname: str) -> Optional[CryptoThreatMatch]:
    """
    Evaluates a domain against crypto wallet drainer patterns,
    brand impersonation of DeFi/exchanges/RWA/hardware wallets, and IDN homograph punycode traps.
    Seamlessly incorporates private custom vault protections if loaded.
    Never blocks essential transaction infrastructure (2FA APNs/FCM, WebAuthn caBLE, WalletConnect).
    """
    if not hostname:
        return None

    h_lower = hostname.lower().strip()

    # 1. Whitelist official RPC endpoints, essential 2FA/push infrastructure, and custom whitelist
    if (h_lower in OFFICIAL_RPC_ENDPOINTS or 
        h_lower in ESSENTIAL_TRANSACTION_INFRASTRUCTURE or 
        h_lower in CUSTOM_WHITELIST or
        any(h_lower.endswith(f".{safe}") for safe in ESSENTIAL_TRANSACTION_INFRASTRUCTURE)):
        return None

    # Check official domains of all active brands (defaults + custom vault)
    for _brand_key, brand in PROTECTED_CRYPTO_BRANDS.items():
        if any(h_lower == d or h_lower.endswith(f".{d}") for d in brand.get("officialDomains", [])):
            return None

    # 2. Check for IDN Homograph Punycode traps on protected brands (e.g. xn--uniswp-... -> uniswáp / Cyrillic)
    if "xn--" in h_lower:
        try:
            decoded = h_lower.encode("ascii").decode("idna")
            # Decompose, strip diacritics, and fold Cyrillic/Greek homoglyphs to ASCII lookalikes
            homoglyph_map = str.maketrans({
                "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
                "α": "a", "ο": "o", "ρ": "p", "ε": "e", "τ": "t", "ν": "v", "ι": "i",
            })
            normalized = "".join(
                c for c in unicodedata.normalize("NFKD", decoded) if not unicodedata.combining(c)
            ).lower().translate(homoglyph_map)
            for brand_key, brand in PROTECTED_CRYPTO_BRANDS.items():
                if brand_key in normalized:
                    return CryptoThreatMatch(
                        domain=h_lower,
                        target_brand=brand["displayName"],
                        threat_type="HOMOGRAPH_PUNYCODE",
                        risk_score=0.99,
                        description=f"Attacco omografo Punycode ({decoded}) per impersonare {brand['displayName']}."
                    )
        except Exception:
            pass

    # 3. Check for specific wallet drainer keywords (default + custom patterns)
    for pattern, threat_type, desc in DRAINER_REGEX_PATTERNS:
        if pattern.search(h_lower):
            return CryptoThreatMatch(
                domain=h_lower,
                target_brand="Web3 Crypto User",
                threat_type=threat_type,
                risk_score=0.95,
                description=desc
            )

    # 4. Check for brand impersonation / typosquatting on DeFi, exchanges, and hardware wallets
    for _brand_key, brand in PROTECTED_CRYPTO_BRANDS.items():
        for kw in brand.get("keywords", []):
            escaped = re.escape(kw)
            regex = re.compile(rf"(^|[-_0-9\.]){escaped}([-_0-9\.]|$)", re.I)
            if regex.search(h_lower):
                return CryptoThreatMatch(
                    domain=h_lower,
                    target_brand=brand["displayName"],
                    threat_type="DAPP_CLONE",
                    risk_score=0.92,
                    description=f"Clone non ufficiale o phishing che imita {brand['displayName']}. Rischio furto fondi/chiavi."
                )

    return None

# ------------------------------------------------------------------------------
# 6. Physical / On-Demand "Stanza Sterile" (Sterile Chamber Manager)
# ------------------------------------------------------------------------------
class SterileChamberManager:
    """
    Manages physical or on-demand 'Stanza Sterile' (Sterile Chamber) sessions.
    Designed for deliberate, exceptional high-risk operations:
    - Initializing Tangem cards or new hardware wallets
    - Transcribing / verifying 24-word seed phrases
    - Executing critical treasury movements

    When active on a client IP:
    1. All non-essential external traffic, ad trackers, and telemetry are blackholed.
    2. Only verified official brand domains, official RPCs, and essential 2FA push
       infrastructure (Apple APNs, Google FCM, WebAuthn caBLE, WalletConnect) are allowed.
    3. Operates out-of-band via Sentinel Totem tap or manual dashboard toggle.
    """
    def __init__(self):
        self._active_sessions: Dict[str, Dict[str, Any]] = {}
        # AdGuard rules injected while a chamber was active, so they can be lifted afterwards
        self._injected_rules: Dict[str, set] = {}

    def record_injected_rule(self, client_ip: str, rule: str) -> None:
        self._injected_rules.setdefault((client_ip or "").strip(), set()).add(rule)

    def pop_injected_rules(self, client_ip: str) -> List[str]:
        return sorted(self._injected_rules.pop((client_ip or "").strip(), set()))

    def collect_expired_rules(self) -> Dict[str, List[str]]:
        """Returns (and forgets) the rules of every client whose chamber is no longer active."""
        expired = [ip for ip in list(self._injected_rules) if not self.is_active(ip)]
        return {ip: self.pop_injected_rules(ip) for ip in expired}

    def activate(self, client_ip: str, duration_minutes: int = 30, reason: str = "Hardware Wallet Setup") -> Dict[str, Any]:
        ip = (client_ip or "").strip()
        now = time.time()
        duration_sec = max(60, duration_minutes * 60)
        session_info = {
            "client_ip": ip,
            "activated_at": now,
            "duration_seconds": duration_sec,
            "expires_at": now + duration_sec,
            "reason": reason,
            "status": "ACTIVE"
        }
        self._active_sessions[ip] = session_info
        return session_info

    def deactivate(self, client_ip: str) -> bool:
        ip = (client_ip or "").strip()
        if ip in self._active_sessions:
            del self._active_sessions[ip]
            return True
        return False

    def is_active(self, client_ip: str) -> bool:
        ip = (client_ip or "").strip()
        session = self._active_sessions.get(ip)
        if not session:
            return False
        if time.time() > session["expires_at"]:
            del self._active_sessions[ip]
            return False
        return True

    def get_status(self, client_ip: Optional[str] = None) -> Dict[str, Any]:
        now = time.time()
        # Clean expired sessions
        expired = [ip for ip, s in self._active_sessions.items() if now > s["expires_at"]]
        for ip in expired:
            del self._active_sessions[ip]

        if client_ip:
            ip = client_ip.strip()
            active = ip in self._active_sessions
            return {
                "client_ip": ip,
                "is_active": active,
                "session": self._active_sessions.get(ip)
            }
        return {
            "active_count": len(self._active_sessions),
            "sessions": list(self._active_sessions.values())
        }

    def evaluate_domain_in_chamber(self, client_ip: str, hostname: str) -> Tuple[bool, str]:
        """
        Validates whether a domain is authorized while client is in a Sterile Chamber.
        Returns (is_allowed, reason).
        """
        if not self.is_active(client_ip):
            return True, "CHAMBER_INACTIVE"

        if not hostname:
            return False, "EMPTY_HOSTNAME"

        h_lower = hostname.lower().strip()

        # 1. Local LAN addresses
        if h_lower.endswith(".local") or h_lower in ("localhost", "127.0.0.1", "::1"):
            return True, "LOCAL_LAN_ALLOWED"

        # 2. Essential transaction infrastructure (2FA, APNs, FCM, WalletConnect)
        if (h_lower in ESSENTIAL_TRANSACTION_INFRASTRUCTURE or 
            any(h_lower.endswith(f".{safe}") for safe in ESSENTIAL_TRANSACTION_INFRASTRUCTURE)):
            return True, "ESSENTIAL_INFRASTRUCTURE_ALLOWED"

        # 3. Official RPC endpoints
        if h_lower in OFFICIAL_RPC_ENDPOINTS:
            return True, "OFFICIAL_RPC_ALLOWED"

        # 4. Custom whitelist
        if h_lower in CUSTOM_WHITELIST:
            return True, "CUSTOM_WHITELIST_ALLOWED"

        # 5. Official domains of all active protected brands (Defaults + Custom Vault)
        for brand_key, brand in PROTECTED_CRYPTO_BRANDS.items():
            if any(h_lower == d or h_lower.endswith(f".{d}") for d in brand.get("officialDomains", [])):
                return True, f"OFFICIAL_BRAND_ALLOWED:{brand.get('displayName', brand_key)}"

        # Everything else is rejected during Sterile Chamber
        return False, "BLOCKED_BY_STERILE_CHAMBER: Dispositivo in Stanza Sterile. Solo endpoint ufficiali e verificati autorizzati."

# Global singleton
sterile_chamber_manager = SterileChamberManager()

def activate_sterile_chamber(client_ip: str, duration_minutes: int = 30, reason: str = "Hardware Wallet Setup") -> Dict[str, Any]:
    return sterile_chamber_manager.activate(client_ip, duration_minutes, reason)

def deactivate_sterile_chamber(client_ip: str) -> bool:
    return sterile_chamber_manager.deactivate(client_ip)

def get_sterile_chamber_status(client_ip: Optional[str] = None) -> Dict[str, Any]:
    return sterile_chamber_manager.get_status(client_ip)

def is_client_in_sterile_chamber(client_ip: str) -> bool:
    return sterile_chamber_manager.is_active(client_ip)

def evaluate_sterile_chamber_domain(client_ip: str, hostname: str) -> Tuple[bool, str]:
    return sterile_chamber_manager.evaluate_domain_in_chamber(client_ip, hostname)

