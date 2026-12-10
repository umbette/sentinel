from aiohttp.test_utils import AioHTTPTestCase
from unittest.mock import AsyncMock, MagicMock
from src.config import Settings
from src.dashboard import SentinelDashboard
from src.health import HealthState
from src.device_shield import is_essential_companion_domain

class TestSentinelDashboard(AioHTTPTestCase):
    async def get_application(self):
        settings = Settings()
        storage = MagicMock()
        resolver = MagicMock()
        storage.count_candidates_by_status.return_value = {"NOTIFIED": 2, "DISMISSED": 9}
        self.health = HealthState()
        self.dashboard = SentinelDashboard(settings, storage, resolver, health=self.health)
        
        # Mock _fetch_adguard_stats so unit test doesn't depend on network
        self.dashboard._fetch_adguard_stats = AsyncMock(return_value={
            "num_dns_queries": 36000,
            "num_blocked_filtering": 10000,
            "top_blocked_domains": [
                {"domain": "api.ad.intl.xiaomi.com", "count": 1500},
                {"domain": "criteo.com", "count": 300}
            ]
        })
        return self.dashboard.app

    async def test_dashboard_html_render(self):
        resp = await self.client.get("/")
        assert resp.status == 200
        text = await resp.text()
        assert "Sentinel Core" in text
        assert "Minacce &amp; Tracker Bloccati" in text or "Minacce & Tracker Bloccati" in text
        assert "Matrice degli Scudi Attivi" in text
        assert "Risparmio" not in text  # no invented savings figures
        assert "Dispositivi a Profilo Stabile" in text
        assert "Risoluzione Rapida Companion App" in text
        assert "Zero-Knowledge" in text
        assert "fetch('/api/" not in text
        assert "./api/stats" in text

    async def test_dashboard_api_stats(self):
        resp = await self.client.get("/api/stats")
        assert resp.status == 200
        data = await resp.json()
        assert data["dns_queries"] == 36000
        assert data["blocked_queries"] == 10000
        assert data["blocked_percentage"] == 27.8
        assert data["shields_total"] == 15
        assert data["shields_active"] == 15
        assert len(data["shields"]) == 15
        assert len(data["top_blocked"]) == 2
        assert data["top_blocked"][0]["domain"] == "api.ad.intl.xiaomi.com"
        assert "estimated_savings_eur" not in data
        assert data["devices"] == []
        assert data["alerts_7d"] == {"notified": 2, "dismissed": 9}
        assert data["baseline"]["total"] == 0
        assert data["system_status"] == "PROTEZIONE ATTIVA"

        # A stalled critical loop is reported, never hidden behind "protected"
        self.health.register("adguard_querylog", 120)
        self.health.fail("adguard_querylog", "HTTP 500")
        data_bad = await (await self.client.get("/api/stats")).json()
        assert data_bad["system_status"].startswith("DEGRADATO")

        # AdGuard unreachable (no stats) is not "protected" either
        self.health.ok("adguard_querylog")
        self.dashboard._fetch_adguard_stats = AsyncMock(return_value={
            "num_dns_queries": 0,
            "num_blocked_filtering": 0,
            "top_blocked_domains": [],
            "reachable": False,
        })
        data_zero = await (await self.client.get("/api/stats")).json()
        assert data_zero["system_status"] == "ADGUARD NON RAGGIUNGIBILE"

    async def test_healthz(self):
        resp = await self.client.get("/healthz")
        assert resp.status == 200
        assert (await resp.json())["status"] == "ok"
        self.health.register("adguard_querylog", 120)
        self.health.fail("adguard_querylog", "boom")
        resp = await self.client.get("/healthz")
        assert resp.status == 503
        body = await resp.json()
        assert body["components"]["adguard_querylog"]["error"] == "boom"

    async def test_dashboard_api_blocked_queries(self):
        resp = await self.client.get("/api/blocked_queries")
        assert resp.status == 200
        data = await resp.json()
        assert "blocked_domains" in data
        assert len(data["blocked_domains"]) == 2
        assert data["blocked_domains"][0]["domain"] == "api.ad.intl.xiaomi.com"

    async def test_dashboard_api_unbreak(self):
        target_domain = "unbreak-test.ecouser.net"
        assert is_essential_companion_domain(target_domain) is False

        resp = await self.client.post("/api/unbreak", json={"domain": target_domain})
        assert resp.status == 200
        data = await resp.json()
        assert data["status"] == "success"
        assert data["domain"] == target_domain
        assert data["rule"] == f"@@||{target_domain}^"

        # Check in-memory allowlist updated
        assert is_essential_companion_domain(target_domain) is True

    async def test_dashboard_api_unbreak_invalid_domain(self):
        resp = await self.client.post("/api/unbreak", json={"domain": "invalid..domain!!"})
        assert resp.status == 400
        data = await resp.json()
        assert data["status"] == "error"

    async def test_dashboard_api_report_unbreak(self):
        resp = await self.client.post("/api/report_unbreak", json={
            "domain": "api-app.test-vacuum.com",
            "device_name": "Test Vacuum Cleaner",
            "device_category": "Robot Aspirapolvere",
            "notes": "L'app compagna dava errore di connessione."
        })
        assert resp.status == 200
        data = await resp.json()
        assert data["status"] == "success"
        assert data["domain"] == "api-app.test-vacuum.com"
        assert "Test Vacuum Cleaner" in data["issue_title"]
        assert "https://github.com/umbette/sentinel/issues/new" in data["github_issue_url"]
        assert "Zero-Knowledge" in data["issue_body"]

    async def test_dashboard_api_report_unbreak_invalid(self):
        resp = await self.client.post("/api/report_unbreak", json={"domain": ""})
        assert resp.status == 400

    async def test_dashboard_api_shields(self):
        resp = await self.client.get("/api/shields")
        assert resp.status == 200
        data = await resp.json()
        assert data["status"] == "success"
        assert len(data["shields"]) == 15
        assert any(s["id"] == "public_venue_guest" for s in data["shields"])
        # Verify console_telemetry exists and has safe description
        console_shield = next((s for s in data["shields"] if s["id"] == "console_telemetry"), None)
        assert console_shield is not None
        assert "SysNAND safe" in console_shield["desc"]

    async def test_dashboard_api_shields_toggle(self):
        # 1. Toggle to PAUSED_1H
        resp = await self.client.post("/api/shields/toggle", json={
            "id": "console_telemetry",
            "status": "PAUSED_1H"
        })
        assert resp.status == 200
        data = await resp.json()
        assert data["status"] == "success"
        assert data["shield"]["status"] == "PAUSED_1H"

        # 2. Toggle back to ACTIVE
        resp2 = await self.client.post("/api/shields/toggle", json={
            "id": "console_telemetry",
            "status": "ACTIVE"
        })
        assert resp2.status == 200
        data2 = await resp2.json()
        assert data2["status"] == "success"
        assert data2["shield"]["status"] == "ACTIVE"

    async def test_dashboard_api_shields_toggle_invalid(self):
        resp = await self.client.post("/api/shields/toggle", json={})
        assert resp.status == 400

    async def test_dashboard_auth_and_csrf_protection(self):
        self.dashboard.settings.dashboard.api_key = "secret_dash_token_42"
        # Missing API key -> 401
        r_unauth = await self.client.get("/api/stats")
        assert r_unauth.status == 401
        # Valid X-API-Key -> 200
        r_auth = await self.client.get("/api/stats", headers={"X-API-Key": "secret_dash_token_42"})
        assert r_auth.status == 200
        # Cross-origin POST -> 403 CSRF rejection
        r_csrf = await self.client.post(
            "/api/shields/toggle",
            json={"id": "console_telemetry", "status": "ACTIVE"},
            headers={"X-API-Key": "secret_dash_token_42", "Origin": "https://attacker.example"},
        )
        assert r_csrf.status == 403
        self.dashboard.settings.dashboard.api_key = ""
