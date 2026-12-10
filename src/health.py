"""
Liveness of Sentinel's critical loops, exposed by the dashboard at /healthz (for Uptime Kuma).

A security daemon that silently stops polling is worse than no daemon: the dashboard keeps
showing "protected" while nothing is analysed. Each component reports success/failure here and
the health endpoint turns stale or failing components into HTTP 503.
"""

import time
from typing import Dict, Optional


class HealthState:
    def __init__(self) -> None:
        self.started_at = time.time()
        # name -> {"ok_at": float, "error_at": float, "error": str, "max_age": float}
        self._components: Dict[str, Dict[str, object]] = {}

    def register(self, name: str, max_age_sec: float) -> None:
        """Declares a critical component that must report success at least every ``max_age_sec``."""
        self._components.setdefault(name, {"ok_at": 0.0, "error_at": 0.0, "error": ""})["max_age"] = float(max_age_sec)

    def ok(self, name: str) -> None:
        comp = self._components.setdefault(name, {"error_at": 0.0, "error": "", "max_age": 0.0})
        comp["ok_at"] = time.time()
        comp["error"] = ""

    def fail(self, name: str, error: str) -> None:
        comp = self._components.setdefault(name, {"ok_at": 0.0, "max_age": 0.0})
        comp["error_at"] = time.time()
        comp["error"] = (error or "error")[:200]

    def snapshot(self, now: Optional[float] = None) -> Dict[str, object]:
        now = time.time() if now is None else now
        components = {}
        healthy = True
        for name, comp in sorted(self._components.items()):
            ok_at = float(comp.get("ok_at") or 0.0)
            max_age = float(comp.get("max_age") or 0.0)
            reference = ok_at or self.started_at  # grace period right after start
            stale = max_age > 0 and (now - reference) > max_age
            error = str(comp.get("error") or "")
            comp_ok = not stale and not (error and float(comp.get("error_at") or 0.0) >= ok_at)
            if max_age > 0 and not comp_ok:
                healthy = False
            components[name] = {
                "ok": comp_ok,
                "last_ok_sec_ago": round(now - ok_at, 1) if ok_at else None,
                "error": error or None,
            }
        return {
            "status": "ok" if healthy else "degraded",
            "uptime_sec": round(now - self.started_at, 1),
            "components": components,
        }

    @property
    def healthy(self) -> bool:
        return self.snapshot()["status"] == "ok"


health = HealthState()
