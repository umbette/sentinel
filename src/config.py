import logging
import os
from typing import List
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings
import yaml

logger = logging.getLogger("sentinel.config")

class AdGuardConfig(BaseModel):
    scheme: str = "http"
    host: str = "127.0.0.1"
    port: int = 8080
    username: str = ""
    password: str = ""
    poll_interval_sec: int = 15
    batch_limit: int = 500

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

class HomeAssistantConfig(BaseModel):
    base_url: str = "http://127.0.0.1:8123"
    ws_url: str = "ws://127.0.0.1:8123/api/websocket"
    token: str = ""
    notify_service: str = "notify"

class GeminiConfig(BaseModel):
    api_key: str = ""
    model: str = "gemini-4-hydrogen"
    timeout_sec: float = 15.0
    thinking_budget: int = 0
    max_calls_per_minute: int = 10
    max_calls_per_day: int = 150
    circuit_breaker_sec: int = 900

class HeuristicsConfig(BaseModel):
    entropy_threshold: float = 3.85
    rate_burst_threshold: int = 30
    rate_window_sec: int = 60
    cleanup_interval_sec: int = 600
    # Registrable domains never flagged by entropy/burst/baseline heuristics (e.g. your employer's
    # corporate domain). Also settable as a comma-separated SENTINEL_TRUSTED_DOMAINS env var.
    trusted_domains: List[str] = Field(default_factory=list)

class BaselineConfig(BaseModel):
    enabled: bool = True
    learning_days: float = 7.0
    # Devices that learn more destinations than this (PCs, phones) are not monitored
    max_profile_size: int = 40
    max_alerts_per_day: int = 3
    # On first start, learn from AdGuard's querylog history instead of waiting learning_days
    bootstrap_from_querylog: bool = True
    bootstrap_max_pages_per_device: int = 40

class ReportConfig(BaseModel):
    # Weekly per-device privacy digest pushed to Home Assistant
    weekly_digest: bool = True
    weekday: int = 6  # 0 = Monday ... 6 = Sunday
    hour: int = 18
    timezone: str = "Europe/Rome"

class StorageConfig(BaseModel):
    db_path: str = "/app/data/hunter_decisions.db"
    # History tables (candidates, access events, audit reports) older than this are pruned
    retention_days: int = 90

class DashboardConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8087
    enabled: bool = True
    api_key: str = ""
    # Extra Host header values accepted besides IP literals, localhost and *.home.arpa/.local/.lan
    allowed_hosts: List[str] = Field(default_factory=list)

class AdmissionConfig(BaseModel):
    enabled: bool = False
    quarantine_unapproved: bool = False
    notify_on_new_device: bool = True

class AuditConfig(BaseModel):
    enabled: bool = True
    retrospective_hours: int = 48
    interval_sec: int = 21600
    startup_delay_sec: int = 45
    check_ports: bool = True
    alert_score_threshold: int = 75
    alert_cooldown_sec: int = 21600

class AccessMonitorConfig(BaseModel):
    enabled: bool = True
    poll_interval_sec: int = 30
    window_sec: int = 300
    ssh_fail_threshold: int = 5
    ha_fail_threshold: int = 3
    ufw_scan_ports_threshold: int = 5
    ufw_burst_threshold: int = 20
    http_auth_fail_threshold: int = 8
    http_scan_threshold: int = 15
    alert_cooldown_sec: int = 21600
    auth_log_path: str = "/host_logs/var_log/auth.log"
    fail2ban_log_path: str = "/host_logs/var_log/fail2ban.log"
    ufw_log_path: str = "/host_logs/var_log/ufw.log"
    ha_log_path: str = "/host_logs/ha_config/home-assistant.log"
    caddy_log_path: str = "/host_logs/caddy/access.log"
    alert_on_external_ssh_success: bool = True

class GuardedAllowConfig(BaseModel):
    """Domains unblocked for one app, watched for use outside that app (see src/guarded_allow.py).
    The rules file is private: keep it in the data directory, never in this repository."""
    enabled: bool = True
    rules_file: str = "/app/data/guarded_allow.yaml"


class AlertExemptionsConfig(BaseModel):
    """Device-shield alerts one device triggers on purpose (see src/alert_exemptions.py).
    The exemptions file is private: keep it in the data directory, never in this repository."""
    enabled: bool = True
    exemptions_file: str = "/app/data/alert_exemptions.yaml"


class BreachWatchConfig(BaseModel):
    """Services that leaked your data, watched for lookalike phishing (see src/breach_watch.py).
    The services file is private: keep it in the data directory, never in this repository."""
    enabled: bool = True
    services_file: str = "/app/data/breach_watch.yaml"


class Settings(BaseSettings):
    adguard: AdGuardConfig = Field(default_factory=AdGuardConfig)
    home_assistant: HomeAssistantConfig = Field(default_factory=HomeAssistantConfig)
    gemini: GeminiConfig = Field(default_factory=GeminiConfig)
    heuristics: HeuristicsConfig = Field(default_factory=HeuristicsConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)
    admission: AdmissionConfig = Field(default_factory=AdmissionConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    access_monitor: AccessMonitorConfig = Field(default_factory=AccessMonitorConfig)
    baseline: BaselineConfig = Field(default_factory=BaselineConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    guarded_allow: GuardedAllowConfig = Field(default_factory=GuardedAllowConfig)
    alert_exemptions: AlertExemptionsConfig = Field(default_factory=AlertExemptionsConfig)
    breach_watch: BreachWatchConfig = Field(default_factory=BreachWatchConfig)

    @classmethod
    def load(cls, config_path: str = "/app/config.yaml") -> "Settings":
        data = {}
        if os.path.exists(config_path):
            with open(config_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        if not isinstance(data, dict):
            logger.warning(f"Ignoring malformed config at {config_path}: top-level YAML must be a mapping")
            data = {}
        # An empty section ("adguard:" with nothing below) loads as None: treat it as {}
        for key, value in list(data.items()):
            if value is None:
                data[key] = {}

        # Merge environment variables (preserve non-empty values over empty env vars)
        adguard_data = data.get("adguard", {})
        adguard_data["username"] = os.getenv("ADGUARD_USERNAME") or adguard_data.get("username", "")
        adguard_data["password"] = os.getenv("ADGUARD_PASSWORD") or adguard_data.get("password", "")
        data["adguard"] = adguard_data

        # Check Home Assistant Supervisor Add-on options (/data/options.json)
        options_path = os.getenv("OPTIONS_PATH", "/data/options.json")
        if os.path.exists(options_path):
            try:
                import json
                from urllib.parse import urlparse
                with open(options_path, "r", encoding="utf-8") as f:
                    ha_options = json.load(f)

                if "adguard_url" in ha_options:
                    parsed = urlparse(ha_options["adguard_url"])
                    data.setdefault("adguard", {})["scheme"] = parsed.scheme or "http"
                    data.setdefault("adguard", {})["host"] = parsed.hostname or "127.0.0.1"
                    data.setdefault("adguard", {})["port"] = parsed.port or (443 if parsed.scheme == "https" else 80)
                if "adguard_username" in ha_options:
                    data.setdefault("adguard", {})["username"] = ha_options["adguard_username"]
                if "adguard_password" in ha_options:
                    data.setdefault("adguard", {})["password"] = ha_options["adguard_password"]
                if "gemini_api_key" in ha_options:
                    data.setdefault("gemini", {})["api_key"] = ha_options["gemini_api_key"]
                if "entropy_threshold" in ha_options:
                    data.setdefault("heuristics", {})["entropy_threshold"] = float(ha_options["entropy_threshold"])
                if "rate_burst_threshold" in ha_options:
                    data.setdefault("heuristics", {})["rate_burst_threshold"] = int(ha_options["rate_burst_threshold"])
                if "rate_window_sec" in ha_options:
                    data.setdefault("heuristics", {})["rate_window_sec"] = int(ha_options["rate_window_sec"])
                if "notify_service" in ha_options:
                    svc = ha_options["notify_service"]
                    if svc.startswith("notify."):
                        svc = svc.replace("notify.", "")
                    data.setdefault("home_assistant", {})["notify_service"] = svc
                if "admission_enabled" in ha_options:
                    data.setdefault("admission", {})["enabled"] = bool(ha_options["admission_enabled"])
                if "quarantine_unapproved" in ha_options:
                    data.setdefault("admission", {})["quarantine_unapproved"] = bool(ha_options["quarantine_unapproved"])
                if "notify_on_new_device" in ha_options:
                    data.setdefault("admission", {})["notify_on_new_device"] = bool(ha_options["notify_on_new_device"])
            except Exception as exc:
                logger.warning(f"Failed parsing HA options at {options_path}: {exc}")

        # Check Home Assistant Supervisor Token (auto-authentication in HA OS Add-on)
        supervisor_token = os.getenv("SUPERVISOR_TOKEN")
        if supervisor_token:
            data.setdefault("home_assistant", {})["token"] = supervisor_token
            data.setdefault("home_assistant", {})["base_url"] = "http://supervisor/core"
            data.setdefault("home_assistant", {})["ws_url"] = "ws://supervisor/core/websocket"

        adguard_data = data.get("adguard", {})
        adguard_data["username"] = os.getenv("ADGUARD_USERNAME") or adguard_data.get("username", "")
        adguard_data["password"] = os.getenv("ADGUARD_PASSWORD") or adguard_data.get("password", "")
        data["adguard"] = adguard_data

        ha_data = data.get("home_assistant", {})
        ha_data["token"] = os.getenv("HASS_TOKEN") or ha_data.get("token", "")
        ha_data["notify_service"] = os.getenv("HASS_NOTIFY_SERVICE") or ha_data.get("notify_service", "notify")
        data["home_assistant"] = ha_data

        gemini_data = data.get("gemini", {})
        gemini_data["api_key"] = os.getenv("GEMINI_API_KEY") or gemini_data.get("api_key", "")
        data["gemini"] = gemini_data

        storage_data = data.get("storage", {})
        data_dir = os.getenv("DATA_DIR")
        if data_dir:
            storage_data["db_path"] = os.path.join(data_dir, "hunter_decisions.db")
        data["storage"] = storage_data

        heur_data = data.get("heuristics", {})
        env_trusted = [d.strip().lower() for d in os.getenv("SENTINEL_TRUSTED_DOMAINS", "").split(",") if d.strip()]
        if env_trusted:
            heur_data["trusted_domains"] = sorted(set(heur_data.get("trusted_domains") or []) | set(env_trusted))
        data["heuristics"] = heur_data

        dash_data = data.get("dashboard", {})
        dash_data["api_key"] = os.getenv("SENTINEL_API_KEY") or os.getenv("DASHBOARD_API_KEY") or dash_data.get("api_key", "")
        data["dashboard"] = dash_data

        return cls(**data)
