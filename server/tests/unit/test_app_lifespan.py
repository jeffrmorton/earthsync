"""Unit tests for the application lifespan and the stream-consumer loop.

These exercise app.py's lifespan (DB pool/Redis wiring, the consume_stream
background task, broadcast, ack semantics) without Docker by patching the
asyncpg pool/schema and using fakeredis for the stream client.
"""

from __future__ import annotations

import asyncio
import json
import time as _time
from datetime import UTC, datetime

import earthsync_server.app as app_module
import fakeredis.aioredis
import numpy as np
import pytest
from earthsync_server.config import Settings
from earthsync_server.constants import SCHUMANN_FREQUENCIES
from earthsync_server.db.store import MemoryStore

STRONG = "x" * 40


class _FakePool:
    async def close(self) -> None:  # pragma: no cover - trivial
        pass


def _sr_signal(sample_rate_hz: int = 256, duration_s: float = 10.0) -> list[float]:
    n = int(sample_rate_hz * duration_s)
    t = np.arange(n) / sample_rate_hz
    sig = np.random.default_rng(0).normal(0.0, 0.5, n)
    amps = (10.0, 8.0, 7.0, 6.0, 5.5, 5.0, 4.5, 4.0)
    for freq, amp in zip(SCHUMANN_FREQUENCIES, amps, strict=True):
        sig += amp * np.sin(2 * np.pi * freq * t)
    return sig.tolist()


def _qburst_signal(sample_rate_hz: int = 256, duration_s: float = 10.0) -> list[float]:
    """An SR signal with a strong transient burst that detect_qburst flags."""
    n = int(sample_rate_hz * duration_s)
    sig = np.array(_sr_signal(sample_rate_hz, duration_s))
    # Inject a high-amplitude transient over one 50 ms window near the middle.
    window = int(sample_rate_hz * 0.05)
    start = n // 2
    sig[start : start + window] += 500.0
    return sig.tolist()


def _message(timestamp: object = 1_700_000_000_000) -> dict:
    return {
        "station_id": "det-001",
        "timestamp": timestamp,
        "location": {"lat": 37.0, "lon": -3.4},
        "samples": _sr_signal(),
        "sample_rate_hz": 256,
        "segment_duration_s": 10.0,
    }


def _build_patched_app(monkeypatch, *, redis_obj=None, store=None, **settings_overrides):
    """create_app() with patched DB + fakeredis, ready to run lifespan."""
    fake_redis = redis_obj or fakeredis.aioredis.FakeRedis(decode_responses=True)
    store = store or MemoryStore()

    async def fake_create_pool(**_kwargs):
        return _FakePool()

    async def fake_initialize_schema(_pool):
        return None

    async def fake_close_pool(_pool):
        return None

    monkeypatch.setattr(app_module, "create_pool", fake_create_pool)
    monkeypatch.setattr(app_module, "initialize_schema", fake_initialize_schema)
    monkeypatch.setattr(app_module, "close_pool", fake_close_pool)
    monkeypatch.setattr(app_module, "DatabaseStore", lambda _pool: store)
    monkeypatch.setattr(app_module.aioredis, "Redis", lambda **_kwargs: fake_redis, raising=True)

    overrides = {
        "jwt_secret": STRONG,
        "api_ingest_key": STRONG,
        "db_password": STRONG,
    }
    overrides.update(settings_overrides)

    monkeypatch.setattr(app_module, "get_settings", lambda: Settings(**overrides))

    app = app_module.create_app()
    app.state.test_redis = fake_redis
    app.state.test_store = store
    return app


@pytest.fixture
def patched_app(monkeypatch):
    return _build_patched_app(monkeypatch)


async def _wait_until(predicate, timeout: float = 3.0) -> bool:
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


async def _wait_until_async(coro_predicate, timeout: float = 3.0) -> bool:
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        if await coro_predicate():
            return True
        await asyncio.sleep(0.02)
    return await coro_predicate()


@pytest.mark.asyncio
async def test_consume_stream_processes_and_stores(patched_app):
    redis = patched_app.state.test_redis
    store = patched_app.state.test_store
    async with patched_app.router.lifespan_context(patched_app):
        await redis.xadd("spectrogram_stream", {"data": json.dumps(_message())})
        ok = await _wait_until(lambda: bool(store._spectrograms.get("det-001")))
        assert ok
        record = store._spectrograms["det-001"][-1]
        # Stamped with the message's own timestamp, not arrival time.
        assert record["timestamp_ms"] == 1_700_000_000_000
        assert "spectrogram" in record
        assert "quality_flags" in record
        assert "noise_floor" in record


@pytest.mark.asyncio
async def test_consume_stream_uses_iso_timestamp(patched_app):
    redis = patched_app.state.test_redis
    store = patched_app.state.test_store
    iso = "2026-03-28T12:00:00Z"
    expected = int(datetime(2026, 3, 28, 12, 0, 0, tzinfo=UTC).timestamp() * 1000)
    async with patched_app.router.lifespan_context(patched_app):
        await redis.xadd("spectrogram_stream", {"data": json.dumps(_message(timestamp=iso))})
        ok = await _wait_until(lambda: bool(store._spectrograms.get("det-001")))
        assert ok
        assert store._spectrograms["det-001"][-1]["timestamp_ms"] == expected


@pytest.mark.asyncio
async def test_consume_stream_acks_poison_message(patched_app):
    """A message that fails to parse/process is still acked (no PEL growth)."""
    redis = patched_app.state.test_redis

    async def _pending_count() -> int:
        info = await redis.xpending("spectrogram_stream", "earthsync_group")
        return info["pending"]

    async with patched_app.router.lifespan_context(patched_app):
        # Structurally broken JSON forces the except path; must still be acked.
        await redis.xadd("spectrogram_stream", {"data": "{not json"})

        async def _acked() -> bool:
            return await _pending_count() == 0

        ok = await _wait_until_async(_acked)
        assert ok
        assert await _pending_count() == 0


@pytest.mark.asyncio
async def test_consume_stream_broadcasts_to_ws_client(patched_app):
    redis = patched_app.state.test_redis

    sent: list[str] = []

    class _FakeWS:
        async def send_text(self, text: str) -> None:
            sent.append(text)

    ws = _FakeWS()
    async with patched_app.router.lifespan_context(patched_app):
        patched_app.state.ws_clients.add(ws)
        await redis.xadd("spectrogram_stream", {"data": json.dumps(_message())})
        ok = await _wait_until(lambda: bool(sent))
        assert ok
        payload = json.loads(sent[-1])
        assert payload["station_id"] == "det-001"


@pytest.mark.asyncio
async def test_broadcast_drops_dead_client(patched_app):
    redis = patched_app.state.test_redis

    class _DeadWS:
        async def send_text(self, _text: str) -> None:
            raise RuntimeError("socket closed")

    dead = _DeadWS()
    async with patched_app.router.lifespan_context(patched_app):
        patched_app.state.ws_clients.add(dead)
        await redis.xadd("spectrogram_stream", {"data": json.dumps(_message())})
        ok = await _wait_until(lambda: dead not in patched_app.state.ws_clients)
        assert ok


@pytest.mark.asyncio
async def test_broadcast_drops_slow_client_on_timeout(patched_app, monkeypatch):
    monkeypatch.setattr(app_module, "_WS_SEND_TIMEOUT_S", 0.05)
    redis = patched_app.state.test_redis

    class _SlowWS:
        async def send_text(self, _text: str) -> None:
            await asyncio.sleep(10.0)

    slow = _SlowWS()
    async with patched_app.router.lifespan_context(patched_app):
        patched_app.state.ws_clients.add(slow)
        await redis.xadd("spectrogram_stream", {"data": json.dumps(_message())})
        ok = await _wait_until(lambda: slow not in patched_app.state.ws_clients)
        assert ok


@pytest.mark.asyncio
async def test_message_timestamp_falls_back_to_now(patched_app, monkeypatch):
    """A message with no timestamp is stamped with arrival time."""
    redis = patched_app.state.test_redis
    store = patched_app.state.test_store
    monkeypatch.setattr(app_module.time, "time", lambda: 12345.0)
    msg = _message()
    del msg["timestamp"]
    async with patched_app.router.lifespan_context(patched_app):
        await redis.xadd("spectrogram_stream", {"data": json.dumps(msg)})
        ok = await _wait_until(lambda: bool(store._spectrograms.get("det-001")))
        assert ok
        assert store._spectrograms["det-001"][-1]["timestamp_ms"] == 12_345_000


def test_message_timestamp_helper_fallback(monkeypatch):
    monkeypatch.setattr(app_module.time, "time", lambda: 1.0)
    assert app_module._message_timestamp_ms({"timestamp": "bad"}) == 1000
    assert app_module._message_timestamp_ms({}) == 1000


def test_ws_capacity_rejects_extra_clients(monkeypatch):
    """Connections beyond max_ws_clients are closed with 1013."""
    from starlette.testclient import TestClient

    app = _build_patched_app(monkeypatch, max_ws_clients=1)
    client = TestClient(app)  # runs the (patched) lifespan
    with client:
        with client.websocket_connect("/ws/data"):
            # One client occupies the only slot; a second must be rejected.
            with pytest.raises(Exception):  # noqa: B017, PT011
                with client.websocket_connect("/ws/data"):
                    pass


@pytest.mark.asyncio
async def test_archiver_cycle_runs(monkeypatch):
    """The archiver background task invokes archive_cycle on its interval."""
    calls: list[int] = []

    async def fake_archive_cycle(self):
        calls.append(1)
        return 5

    monkeypatch.setattr(app_module.Archiver, "archive_cycle", fake_archive_cycle)
    app = _build_patched_app(monkeypatch, cleanup_interval_s=0, cross_validation_interval_s=3600)
    async with app.router.lifespan_context(app):
        assert await _wait_until(lambda: len(calls) >= 1)


@pytest.mark.asyncio
async def test_archiver_error_is_logged(monkeypatch):
    """An exception in archive_cycle is caught and the task keeps running."""
    calls = {"n": 0}

    async def boom(self):
        calls["n"] += 1
        raise RuntimeError("archive failed")

    monkeypatch.setattr(app_module.Archiver, "archive_cycle", boom)
    app = _build_patched_app(monkeypatch, cleanup_interval_s=0, cross_validation_interval_s=3600)
    async with app.router.lifespan_context(app):
        assert await _wait_until(lambda: calls["n"] >= 1)


@pytest.mark.asyncio
async def test_cross_validator_error_is_logged(monkeypatch):
    """An exception while storing a cross-validation result is caught."""
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    store = MemoryStore()
    calls = {"n": 0}

    async def boom(self, station_id, result):
        calls["n"] += 1
        raise RuntimeError("store failed")

    monkeypatch.setattr(type(store), "store_cross_validation", boom)
    app = _build_patched_app(
        monkeypatch,
        redis_obj=redis,
        store=store,
        cross_validation_interval_s=0,
        cleanup_interval_s=3600,
    )
    async with app.router.lifespan_context(app):
        await redis.xadd("spectrogram_stream", {"data": json.dumps(_message())})
        assert await _wait_until(lambda: calls["n"] >= 1)


@pytest.mark.asyncio
async def test_cross_validator_cycle_runs(monkeypatch):
    """The cross-validator task validates tracked stations on its interval."""
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    store = MemoryStore()
    app = _build_patched_app(
        monkeypatch,
        redis_obj=redis,
        store=store,
        cross_validation_interval_s=0,
        cleanup_interval_s=3600,
    )
    async with app.router.lifespan_context(app):
        # Feed a segment so the processor has tracked stations to validate.
        await redis.xadd("spectrogram_stream", {"data": json.dumps(_message())})
        ok = await _wait_until(lambda: bool(store._cross_validations))
        assert ok


@pytest.mark.asyncio
async def test_qburst_correlation_persists_and_surfaces(monkeypatch):
    """A global Q-burst across stations is correlated, persisted, and surfaced.

    Two stations report a Q-burst at near-identical timestamps. The periodic
    correlation task must detect the global event, persist it via the store,
    and the public /api/public/qbursts endpoint must return it.
    """
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    store = MemoryStore()
    # A modest interval so both segments are recorded into the correlator buffer
    # within one window before the first correlation cycle fires and clears it.
    app = _build_patched_app(
        monkeypatch,
        redis_obj=redis,
        store=store,
        qburst_correlation_interval_s=2,
        cleanup_interval_s=3600,
        cross_validation_interval_s=3600,
    )
    ts = int(_time.time() * 1000)  # recent, within the 24 h window
    msg_a = _message(timestamp=ts)
    msg_a["station_id"] = "det-A"
    msg_a["samples"] = _qburst_signal()
    msg_b = _message(timestamp=ts + 500)  # within the 2 s correlation window
    msg_b["station_id"] = "det-B"
    msg_b["samples"] = _qburst_signal()
    async with app.router.lifespan_context(app):
        await redis.xadd("spectrogram_stream", {"data": json.dumps(msg_a)})
        await redis.xadd("spectrogram_stream", {"data": json.dumps(msg_b)})
        ok = await _wait_until(lambda: bool(store._qbursts), timeout=6.0)
        assert ok
        event = store._qbursts[-1]
        assert event["num_stations"] == 2
        assert sorted(event["station_ids"]) == ["det-A", "det-B"]
        # And it is surfaced by the public endpoint.
        from httpx import ASGITransport, AsyncClient

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            resp = await c.get("/api/public/qbursts")
        assert resp.status_code == 200
        surfaced = resp.json()
        assert any(e["num_stations"] == 2 for e in surfaced)


@pytest.mark.asyncio
async def test_qburst_correlator_buffer_cleared_each_cycle(monkeypatch):
    """The correlator buffer is bounded: it is cleared after each cycle."""
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    store = MemoryStore()
    cleared = {"n": 0}
    from earthsync_server.services.qburst_correlator import QBurstCorrelator

    real_clear = QBurstCorrelator.clear_buffer

    def counting_clear(self):
        cleared["n"] += 1
        return real_clear(self)

    monkeypatch.setattr(QBurstCorrelator, "clear_buffer", counting_clear)
    app = _build_patched_app(
        monkeypatch,
        redis_obj=redis,
        store=store,
        qburst_correlation_interval_s=0,
        cleanup_interval_s=3600,
        cross_validation_interval_s=3600,
    )
    async with app.router.lifespan_context(app):
        assert await _wait_until(lambda: cleared["n"] >= 1)


@pytest.mark.asyncio
async def test_qburst_correlator_error_is_logged(monkeypatch):
    """An exception in the correlation cycle is caught and the task survives."""
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    store = MemoryStore()
    calls = {"n": 0}
    from earthsync_server.services.qburst_correlator import QBurstCorrelator

    def boom(self):
        calls["n"] += 1
        raise RuntimeError("correlate failed")

    monkeypatch.setattr(QBurstCorrelator, "check_global_events", boom)
    app = _build_patched_app(
        monkeypatch,
        redis_obj=redis,
        store=store,
        qburst_correlation_interval_s=0,
        cleanup_interval_s=3600,
        cross_validation_interval_s=3600,
    )
    async with app.router.lifespan_context(app):
        assert await _wait_until(lambda: calls["n"] >= 1)


@pytest.mark.asyncio
async def test_stream_consumer_error_recovers(monkeypatch):
    """If xreadgroup raises, the loop logs and retries rather than dying."""
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    calls = {"n": 0}
    real_xreadgroup = redis.xreadgroup

    async def flaky_xreadgroup(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("redis hiccup")
        return await real_xreadgroup(*args, **kwargs)

    monkeypatch.setattr(redis, "xreadgroup", flaky_xreadgroup)
    app = _build_patched_app(monkeypatch, redis_obj=redis)
    async with app.router.lifespan_context(app):
        # First call raises -> loop sleeps 1s then retries.
        assert await _wait_until(lambda: calls["n"] >= 2, timeout=4.0)


@pytest.mark.asyncio
async def test_lifespan_rejects_default_secret(monkeypatch):
    """Lifespan validates secrets and refuses to start with a known default."""

    async def fake_create_pool(**_kwargs):
        return _FakePool()

    monkeypatch.setattr(app_module, "create_pool", fake_create_pool)
    monkeypatch.setattr(app_module, "initialize_schema", lambda _p: None)

    def _weak_settings():
        return Settings(
            jwt_secret="change-me-in-production-32chars!",
            api_ingest_key=STRONG,
            db_password=STRONG,
        )

    monkeypatch.setattr(app_module, "get_settings", _weak_settings)
    app = app_module.create_app()
    with pytest.raises(RuntimeError, match="EARTHSYNC_JWT_SECRET"):
        async with app.router.lifespan_context(app):
            pass
