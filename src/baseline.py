"""
Per-device DNS destination baseline ("what does this device normally talk to?").

IoT devices have an almost frozen set of destinations: on the reference network an Echo Dot
contacted 17 registrable domains in 20 days and only one new one after a 7-day learning
window. A *new* destination for such a device is a far stronger signal than generic
entropy/burst heuristics, which mostly flag CDN hashes and corporate infrastructure.

Devices whose profile is large (PCs, phones, tablets: dozens of new domains per day) are
classified DYNAMIC automatically and never alert, so no manual device categorization is needed.

States:
- LEARNING: collecting destinations for ``learning_days``.
- STABLE:   learned profile ≤ ``max_profile_size`` domains → new destinations are reported.
- DYNAMIC:  profile too large → observed silently.
"""

import datetime
import logging
import time
from dataclasses import dataclass
from typing import Dict, Optional, Set

logger = logging.getLogger("sentinel.baseline")

LEARNING = "LEARNING"
STABLE = "STABLE"
DYNAMIC = "DYNAMIC"

NEW_DESTINATION = "NEW_DESTINATION"
PROFILE_DRIFT = "PROFILE_DRIFT"

# Phones, tablets and computers contact new services every day, but when they use AdGuard only
# occasionally (Wi-Fi off, Private DNS, corporate VPN) their learned profile stays small and they
# would look "stable". Measured on the reference network: one phone = 7 bogus events per week.
GENERAL_PURPOSE_CATEGORIES = frozenset({"MOBILE", "COMPUTER", "YOUTH_DEVICE"})


def device_key_for(client_ip: str, device_record: Optional[Dict[str, object]]) -> str:
    """Stable identity of a device for its baseline: MAC when known (survives DHCP changes), else IP."""
    mac = str((device_record or {}).get("mac") or "").strip().upper()
    return mac or client_ip


@dataclass
class _Profile:
    started_at: float
    status: str
    alerts_day: str = ""
    alerts_today: int = 0


@dataclass
class BaselineEvent:
    kind: str               # NEW_DESTINATION or PROFILE_DRIFT
    device_key: str
    apex: str
    profile_size: int
    sample_domains: list


class DeviceBaseline:
    def __init__(
        self,
        storage,
        enabled: bool = True,
        learning_days: float = 7.0,
        max_profile_size: int = 40,
        max_alerts_per_day: int = 3,
    ):
        self.storage = storage
        self.enabled = enabled
        self.learning_sec = max(0.0, float(learning_days)) * 86400.0
        self.max_profile_size = max(1, int(max_profile_size))
        self.max_alerts_per_day = max(1, int(max_alerts_per_day))
        self._domains: Dict[str, Set[str]] = {}
        self._profiles: Dict[str, _Profile] = {}
        # While a historical bootstrap is running, profiles must not graduate on partial data
        self.bootstrapping = False

    # ------------------------------------------------------------------ state
    def _load(self, device_key: str, now: float) -> _Profile:
        prof = self._profiles.get(device_key)
        if prof is not None:
            return prof
        row = self.storage.get_baseline_profile(device_key)
        if row:
            prof = _Profile(
                started_at=float(row["started_at"]),
                status=row["status"],
                alerts_day=row.get("alerts_day") or "",
                alerts_today=int(row.get("alerts_today") or 0),
            )
        else:
            prof = _Profile(started_at=now, status=LEARNING)
            self.storage.save_baseline_profile(device_key, prof.started_at, prof.status, "", 0)
        self._profiles[device_key] = prof
        self._domains[device_key] = set(self.storage.get_baseline_domains(device_key))
        return prof

    def _persist(self, device_key: str, prof: _Profile) -> None:
        self.storage.save_baseline_profile(
            device_key, prof.started_at, prof.status, prof.alerts_day, prof.alerts_today
        )

    def _maybe_graduate(self, device_key: str, prof: _Profile, now: float) -> None:
        if self.bootstrapping:
            return
        known = len(self._domains.get(device_key, ()))
        if prof.status == STABLE and known > self.max_profile_size:
            # The device kept drifting well past what a fixed-function device does: stop reporting
            prof.status = DYNAMIC
            self._persist(device_key, prof)
            logger.info(f"Baseline {device_key}: profile grew to {known} destinations → DYNAMIC (no longer monitored).")
        elif prof.status == LEARNING:
            if known > self.max_profile_size:
                prof.status = DYNAMIC
                self._persist(device_key, prof)
                logger.info(f"Baseline {device_key}: {known} destinations while learning → DYNAMIC (not monitored).")
            elif now - prof.started_at >= self.learning_sec:
                prof.status = STABLE
                self._persist(device_key, prof)
                logger.info(f"Baseline {device_key}: learned {known} destinations → STABLE (new destinations reported).")

    # --------------------------------------------------------------- public
    def observe(self, device_key: str, apex: str, now: Optional[float] = None) -> Optional[BaselineEvent]:
        """Records that ``device_key`` contacted ``apex``; returns an event when it is worth reporting."""
        if not self.enabled or not device_key or not apex:
            return None
        now = time.time() if now is None else now
        prof = self._load(device_key, now)
        known = self._domains.setdefault(device_key, set())
        if apex in known:
            self._maybe_graduate(device_key, prof, now)
            return None

        known.add(apex)
        self.storage.add_baseline_domain(device_key, apex, now)
        self._maybe_graduate(device_key, prof, now)
        if prof.status != STABLE or self.bootstrapping:
            return None  # profiles are incomplete while history is still being loaded

        day = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%d")
        if prof.alerts_day != day:
            prof.alerts_day, prof.alerts_today = day, 0
        prof.alerts_today += 1
        self._persist(device_key, prof)

        if prof.alerts_today > self.max_alerts_per_day + 1:
            return None  # already reported a drift today: stay quiet
        kind = NEW_DESTINATION if prof.alerts_today <= self.max_alerts_per_day else PROFILE_DRIFT
        sample = sorted(d for d in known if d != apex)[:8]
        return BaselineEvent(kind, device_key, apex, len(known) - 1, sample)

    def exclude(self, device_key: str, reason: str = "general-purpose device") -> bool:
        """Marks a device as not profiled (DYNAMIC). Returns True when its status changed."""
        if not self.enabled or not device_key:
            return False
        prof = self._load(device_key, time.time())
        if prof.status == DYNAMIC:
            return False
        prof.status = DYNAMIC
        self._persist(device_key, prof)
        logger.info(f"Baseline {device_key}: {reason} → DYNAMIC (not monitored).")
        return True

    def learn(self, device_key: str, apex: str, first_seen: float) -> None:
        """Bootstrap helper: adds a historical destination without alerting (keeps the earliest start)."""
        if not device_key or not apex:
            return
        prof = self._load(device_key, first_seen)
        if first_seen < prof.started_at:
            prof.started_at = first_seen
            self._persist(device_key, prof)
        known = self._domains.setdefault(device_key, set())
        if apex not in known:
            known.add(apex)
            self.storage.add_baseline_domain(device_key, apex, first_seen)

    def finalize(self, now: Optional[float] = None) -> None:
        """Ends a bootstrap and re-evaluates every loaded profile."""
        self.bootstrapping = False
        now = time.time() if now is None else now
        for key, prof in list(self._profiles.items()):
            self._maybe_graduate(key, prof, now)

    def summary(self, device_key: str) -> Dict[str, object]:
        row = self.storage.get_baseline_profile(device_key)
        if not row:
            return {"status": "UNKNOWN", "domains": 0, "learning_days_left": 0.0}
        return self._summarize(row, self.storage.count_baseline_domains(device_key))

    def overview(self) -> Dict[str, Dict[str, object]]:
        """device_key -> summary for every profile, from a single storage query."""
        return {
            row["device_key"]: self._summarize(row, int(row.get("domains") or 0))
            for row in self.storage.get_baseline_overview()
        }

    def _summarize(self, row: Dict[str, object], count: int) -> Dict[str, object]:
        status = str(row["status"])
        if status == LEARNING and count > self.max_profile_size:
            status = DYNAMIC
        days_left = 0.0
        if status == LEARNING:
            days_left = max(0.0, (float(row["started_at"]) + self.learning_sec - time.time()) / 86400.0)
        return {"status": status, "domains": count, "learning_days_left": round(days_left, 1)}
