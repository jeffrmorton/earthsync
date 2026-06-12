"""Tests for production secret validation."""

import pytest
from earthsync_server.config import Settings, validate_production_secrets

_STRONG = "a" * 40  # 40 bytes, not a known default


def _settings(**overrides) -> Settings:
    base = {
        "jwt_secret": _STRONG,
        "api_ingest_key": _STRONG,
        "db_password": _STRONG,
    }
    base.update(overrides)
    return Settings(**base)


def test_strong_secrets_pass():
    validate_production_secrets(_settings())


def test_known_default_jwt_secret_rejected():
    with pytest.raises(RuntimeError, match="EARTHSYNC_JWT_SECRET"):
        validate_production_secrets(_settings(jwt_secret="change-me-in-production-32chars!"))


def test_known_default_api_key_rejected():
    with pytest.raises(RuntimeError, match="EARTHSYNC_API_INGEST_KEY"):
        validate_production_secrets(_settings(api_ingest_key="changeme-in-production"))


def test_known_default_db_password_rejected():
    with pytest.raises(RuntimeError, match="EARTHSYNC_DB_PASSWORD"):
        validate_production_secrets(_settings(db_password="password"))


def test_short_secret_rejected():
    with pytest.raises(RuntimeError, match="at least 32 bytes"):
        validate_production_secrets(_settings(jwt_secret="tooshort"))


def test_station_api_keys_defaults_empty():
    assert _settings().station_api_keys == {}


def test_station_api_keys_round_trip():
    s = _settings(station_api_keys={"det-A": "key-a", "det-B": "key-b"})
    assert s.station_api_keys == {"det-A": "key-a", "det-B": "key-b"}
