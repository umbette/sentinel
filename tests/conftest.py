import os
import pytest
import tempfile
from src.storage import StorageEngine
from src.heuristics import HeuristicsEngine

@pytest.fixture
def temp_storage():
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        storage = StorageEngine(tmp.name)
        yield storage

@pytest.fixture
def heuristics():
    return HeuristicsEngine(entropy_threshold=3.85, rate_burst_threshold=5, rate_window_sec=2)


# Default Settings() point at the AdGuard Home / Home Assistant of the host running the tests.
# On a real Sentinel server a test that forgets a mock would rewrite live filtering rules or push
# real notifications: fail loudly instead.
_LIVE_SERVICE_PORTS = {8080, 8123}
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


@pytest.fixture(autouse=True)
def _block_live_local_services(monkeypatch):
    import aiohttp
    import yarl

    original = aiohttp.ClientSession._request

    async def guarded(self, method, str_or_url, *args, **kwargs):
        url = yarl.URL(str(str_or_url))
        if url.host in _LOCAL_HOSTS and url.port in _LIVE_SERVICE_PORTS:
            log_path = os.environ.get("SENTINEL_GUARD_LOG")
            if log_path:
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(f"{os.environ.get('PYTEST_CURRENT_TEST', '?')} {method} {url}\n")
            raise RuntimeError(f"Test tried to reach a live local service: {method} {url}")
        return await original(self, method, str_or_url, *args, **kwargs)

    monkeypatch.setattr(aiohttp.ClientSession, "_request", guarded)
    yield


@pytest.fixture(autouse=True)
def _no_real_reverse_dns(monkeypatch):
    """PTR lookups depend on the machine's network (CI runners answer with cloud hostnames)."""
    import socket

    def _no_ptr(*args, **kwargs):
        raise socket.herror(1, "reverse DNS disabled in tests")

    monkeypatch.setattr(socket, "getnameinfo", _no_ptr)
    monkeypatch.setattr(socket, "gethostbyaddr", _no_ptr)
    yield


@pytest.fixture(autouse=True)
def _no_real_arp_table(monkeypatch):
    """The resolver reads the host's ARP cache: on a real LAN it would leak live MACs into tests."""
    import src.device_resolver as resolver_mod

    monkeypatch.setattr(resolver_mod, "_read_arp_mac_table", lambda *a, **k: {})
    yield
