"""Integration test configuration.

Integration tests run against a live server started via Docker Compose
(see test_full_pipeline.py module docstring). When that server is not
reachable -- the common case in CI and local unit runs -- the whole
integration module is skipped rather than failing with connection errors.
Set EARTHSYNC_RUN_INTEGRATION=1 to force the tests to run (and fail loudly)
even if the reachability probe is inconclusive.
"""

import os

import httpx
import pytest

BASE_URL = os.environ.get("EARTHSYNC_TEST_URL", "http://localhost:3001")


def _server_reachable() -> bool:
    """Return True if the integration target server answers /health."""
    if os.environ.get("EARTHSYNC_RUN_INTEGRATION") == "1":
        return True
    try:
        resp = httpx.get(f"{BASE_URL}/health", timeout=1.0)
    except httpx.HTTPError:
        return False
    return resp.status_code == 200


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: integration tests requiring Docker services")


def pytest_collection_modifyitems(config, items):
    """Skip integration tests when the live server is unreachable."""
    if _server_reachable():
        return
    skip_integration = pytest.mark.skip(
        reason="integration server unreachable (start Docker Compose or set "
        "EARTHSYNC_RUN_INTEGRATION=1)"
    )
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip_integration)
