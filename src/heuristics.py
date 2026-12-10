import os
import math
import time
from pathlib import Path
from collections import Counter
from typing import Tuple, Dict, Optional, Set
import tldextract

# High-traffic popular services, CDN providers, and enterprise VPN/proxy infra to bypass
KNOWN_BENIGN_DOMAINS = {
    "google.com", "googlevideo.com", "youtube.com", "gstatic.com", "googleapis.com",
    "googleusercontent.com", "usercontent.goog", "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com",
    "microsoft.com", "windowsupdate.com", "live.com", "office.com", "bing.com", "azure.com",
    "signalr.net", "amazon.com", "amazonaws.com", "aiv-cdn.net", "media-amazon.com",
    "amazonvideo.com", "netflix.com", "nflxvideo.net", "nflximg.net",
    "cloudflare.com", "cloudflare-dns.com", "akamaihd.net", "akamaized.net",
    "github.com", "githubusercontent.com", "docker.com", "docker.io",
    "spotify.com", "scdn.co", "spotifycdn.com", "melcloud.com", "bambulab.com",
    "tuya.com", "tuyaeu.com", "home-assistant.io", "casas.org",
    "iotcplatform.com", "cdn5th.com", "fastly-edge.com", "run.app",
    "cloudfront.net", "a2z.com", "fbcdn.net", "facebook.com", "instagram.com",
    "zscloud.net", "zscaler.net", "zscaler.com", "zscalertwo.net", "zscalerthree.net",
    "aws.dev",
    "sharepoint.com", "windows.net", "microsoftonline.com", "office.net",
    "whiteboard.ms", "msftconnecttest.com", "msedge.net",
    "pv-cdn.net", "brightcovecdn.com", "printables.com", "ecouser.net",
    "midasplayer.cloud", "marketingcloudapis.com", "fastly.net", "akamaiedge.net", "akamai.net",
}

INFRASTRUCTURE_SUFFIXES = (
    ".in-addr.arpa", ".ip6.arpa", ".arpa", ".local", ".lan", ".home", ".internal"
)

# Windows Active Directory SRV records & enterprise auto-proxy discovery prefixes
BENIGN_INFRA_PREFIXES = (
    "_ldap._tcp.", "_kerberos._tcp.", "_kerberos._udp.", "_gc._tcp.",
    "_kpasswd._tcp.", "_kpasswd._udp.", "_msdcs.", "wpad.", "isatap.",
)

def calculate_shannon_entropy(text: str) -> float:
    """Calculates byte/character Shannon entropy: H = -sum(p * log2(p))."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

MAX_RATE_BUCKETS = 10000

class HeuristicsEngine:
    def __init__(self, entropy_threshold: float = 3.85, 
                 rate_burst_threshold: int = 30, rate_window_sec: int = 60,
                 trusted_domains: Optional[Set[str]] = None):
        self.entropy_threshold = entropy_threshold
        # User-declared trusted registrable domains (e.g. corporate network of a work laptop)
        self.trusted_domains = {d.lower().strip(".") for d in (trusted_domains or ()) if d}
        self.rate_burst_threshold = rate_burst_threshold
        self.rate_window_sec = rate_window_sec
        tld_cache_env = os.environ.get("TLD_CACHE_DIR")
        if tld_cache_env:
            cache_dir = Path(tld_cache_env)
        elif Path("/app").is_dir() and os.access("/app", os.W_OK):
            cache_dir = Path("/app/data/.tld_cache")
        else:
            cache_dir = Path(__file__).resolve().parent.parent / "data" / ".tld_cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        self.extractor = tldextract.TLDExtract(cache_dir=str(cache_dir))
        # In-memory rate tracker: (client_ip, apex_domain) -> list of timestamps
        self._rate_buckets: Dict[Tuple[str, str], list] = {}

    def is_known_benign(self, apex_domain: str) -> bool:
        apex = apex_domain.lower()
        return apex in KNOWN_BENIGN_DOMAINS or apex in self.trusted_domains

    @staticmethod
    def is_benign_infrastructure(domain: str) -> bool:
        d_lower = domain.lower().strip(".")
        if d_lower.endswith(INFRASTRUCTURE_SUFFIXES) or d_lower in ("in-addr.arpa", "ip6.arpa", "arpa"):
            return True
        if d_lower.startswith(BENIGN_INFRA_PREFIXES) or "._msdcs." in d_lower:
            return True
        return False

    def get_apex(self, domain: str) -> str:
        clean = domain.lower().strip(".")
        ext = self.extractor(clean)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
        parts = [p for p in clean.split(".") if p]
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return clean

    def get_public_apex(self, domain: str) -> Optional[str]:
        """Registrable domain under a real public suffix, or None for local/reverse names (.home, .arpa, ...)."""
        ext = self.extractor(domain.lower().strip("."))
        if not ext.domain or not ext.suffix or ext.suffix == "arpa" or ext.suffix.endswith(".arpa"):
            return None
        return f"{ext.domain}.{ext.suffix}"

    def evaluate_entropy(self, domain: str) -> Tuple[bool, float, str]:
        """
        Evaluates multi-label entropy across both SLD and subdomains.
        Returns: (is_dga_candidate, max_entropy, label_flagged)
        """
        if self.is_benign_infrastructure(domain):
            return False, 0.0, ""

        ext = self.extractor(domain)
        apex = f"{ext.domain}.{ext.suffix}".lower()
        if self.is_known_benign(apex):
            return False, 0.0, ""

        labels_to_test = []
        if ext.domain:
            labels_to_test.append(("sld", ext.domain))
        if ext.subdomain:
            for sub in ext.subdomain.split("."):
                if len(sub) >= 6:  # Only test non-trivial subdomain labels
                    labels_to_test.append((f"subdomain:{sub}", sub))

        max_entropy = 0.0
        flagged_label = ""
        is_candidate = False

        for _label_type, label in labels_to_test:
            # Clean label
            clean = "".join([c for c in label if c.isalnum()])
            if len(clean) < 7:
                continue
            
            ent = calculate_shannon_entropy(clean)
            if ent > max_entropy:
                max_entropy = ent
                flagged_label = label

            # DGA heuristic:
            # Note on information theory: For len < 15, max possible Shannon entropy is < 3.85 (log2(14) ~ 3.81).
            # Pure dictionary words of 10 unique chars (e.g. "sharepoint", "whiteboard") hit ent/log2(10) = 1.00,
            # so for 10 <= len < 15 we require both high normalized entropy (>= 0.96) and a syntactic DGA signal
            # (digits, low vowel ratio < 20%, or >= 5 consecutive consonants).
            clean_len = len(clean)
            if clean_len >= 15 and ent >= self.entropy_threshold:
                is_candidate = True
            elif 10 <= clean_len < 15:
                max_possible = math.log2(clean_len)
                if max_possible > 0 and (ent / max_possible) >= 0.96:
                    has_digit = any(c.isdigit() for c in clean)
                    vowels = sum(1 for c in clean.lower() if c in "aeiouy")
                    vowel_ratio = vowels / clean_len
                    max_cons_run = 0
                    cur_cons = 0
                    for c in clean.lower():
                        if c.isalpha() and c not in "aeiouy":
                            cur_cons += 1
                            if cur_cons > max_cons_run:
                                max_cons_run = cur_cons
                        else:
                            cur_cons = 0
                    if has_digit or vowel_ratio < 0.20 or max_cons_run >= 5:
                        is_candidate = True

        return is_candidate, round(max_entropy, 2), flagged_label

    def record_query_and_check_burst(self, client_ip: str, domain: str) -> Tuple[bool, int]:
        """
        Tracks query velocity per (client_ip, apex_domain).
        Returns: (is_burst, current_count)
        """
        if self.is_benign_infrastructure(domain):
            return False, 0

        apex = self.get_apex(domain)
        if self.is_known_benign(apex):
            return False, 0
        
        now = time.time()
        key = (client_ip, apex)
        
        # Guard against unbounded memory consumption during massive DGA flood attacks
        if key not in self._rate_buckets and len(self._rate_buckets) >= MAX_RATE_BUCKETS:
            self.cleanup_stale_buckets()
            if len(self._rate_buckets) >= MAX_RATE_BUCKETS:
                # Evict oldest entry if still at ceiling
                oldest_key = next(iter(self._rate_buckets))
                del self._rate_buckets[oldest_key]

        if key not in self._rate_buckets:
            self._rate_buckets[key] = []
        
        bucket = self._rate_buckets[key]
        bucket.append(now)
        
        # Expire timestamps outside the sliding window
        cutoff = now - self.rate_window_sec
        # In-place prune
        self._rate_buckets[key] = [t for t in bucket if t > cutoff]
        count = len(self._rate_buckets[key])
        
        is_burst = count >= self.rate_burst_threshold
        return is_burst, count

    def cleanup_stale_buckets(self):
        """Prunes tracking buckets inactive for over 2x window period to prevent RAM leaks."""
        now = time.time()
        cutoff = now - (self.rate_window_sec * 2)
        keys_to_delete = []
        for key, bucket in self._rate_buckets.items():
            valid = [t for t in bucket if t > cutoff]
            if not valid:
                keys_to_delete.append(key)
            else:
                self._rate_buckets[key] = valid
        for key in keys_to_delete:
            del self._rate_buckets[key]
