"""
Container HEALTHCHECK: exits 0 only when the dashboard's /healthz reports every critical loop alive.

Standard library only: the container is CPU-capped (0.2 CPU) and importing pydantic/yaml alone
takes 5-15 s there, longer than any sensible healthcheck timeout.
"""

import os
import re
import sys
import urllib.request

DEFAULT_PORT = 8087


def dashboard_port(config_path: str) -> int:
    """Reads ``dashboard.port`` from the YAML config with a minimal line parser (no yaml import)."""
    try:
        with open(config_path, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return DEFAULT_PORT
    in_dashboard = False
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_dashboard = line.split("#", 1)[0].strip() == "dashboard:"
            continue
        if in_dashboard:
            m = re.match(r"^\s+port:\s*[\"']?(\d+)", line)
            if m:
                return int(m.group(1))
    return DEFAULT_PORT


def main() -> int:
    port = dashboard_port(os.getenv("SENTINEL_CONFIG", "/app/config.yaml"))
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=8) as resp:
            return 0 if resp.status == 200 else 1
    except Exception as exc:  # 503 raises HTTPError too
        print(f"healthcheck failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
