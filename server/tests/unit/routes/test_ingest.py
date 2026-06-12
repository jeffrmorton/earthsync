"""Tests for data ingestion endpoint.

The ingest route enqueues validated payloads onto the same Redis stream the
simulator publishes to (``spectrogram_stream``), in the same JSON envelope the
StreamProcessor consumes, so the HTTP/firmware path and the LAN/simulator path
converge on the one DSP pipeline.
"""

import json

import numpy as np
import pytest
from earthsync_server.config import Settings
from earthsync_server.services.stream_processor import StreamProcessor

API_KEY = "test-api-ingest-key"


class _FakeRedis:
    """Records xadd calls so the route's enqueue can be asserted."""

    def __init__(self) -> None:
        self.adds: list[tuple[str, dict, dict]] = []

    async def xadd(self, stream: str, fields: dict, **kwargs) -> str:
        self.adds.append((stream, fields, kwargs))
        return "1-0"


@pytest.fixture
def fake_redis(app):
    redis = _FakeRedis()
    app.state.redis = redis
    return redis


def _valid_ingest_body(num_samples: int = 2560) -> dict:
    return {
        "station_id": "det-001",
        "timestamp": "2025-01-01T00:00:00Z",
        "location": {"lat": 37.0, "lon": -3.4},
        "samples": [0.0] * num_samples,
        "sample_rate_hz": 256,
        "segment_duration_s": 10.0,
    }


@pytest.mark.asyncio
async def test_ingest_valid(client, fake_redis):
    resp = await client.post(
        "/api/data-ingest",
        json=_valid_ingest_body(),
        headers={"X-API-Key": API_KEY},
    )
    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "accepted"
    assert data["station_id"] == "det-001"


@pytest.mark.asyncio
async def test_ingest_enqueues_stream_envelope(client, fake_redis):
    """Ingested data is enqueued onto spectrogram_stream as a DSP envelope.

    The route must NOT write a metadata-only record to the store; instead it
    enqueues the payload so the StreamProcessor (Redis consumer) processes it.
    """
    await client.post(
        "/api/data-ingest",
        json=_valid_ingest_body(),
        headers={"X-API-Key": API_KEY},
    )
    assert len(fake_redis.adds) == 1
    stream, fields, kwargs = fake_redis.adds[0]
    assert stream == "spectrogram_stream"
    # maxlen/approximate match the simulator's xadd so the stream stays bounded.
    assert kwargs == {"maxlen": 1000, "approximate": True}
    # Same envelope shape the simulator uses: a single "data" JSON field.
    assert set(fields) == {"data"}
    payload = json.loads(fields["data"])
    assert payload["station_id"] == "det-001"
    assert payload["sample_rate_hz"] == 256
    assert payload["segment_duration_s"] == 10.0
    assert payload["location"] == {"lat": 37.0, "lon": -3.4}
    assert payload["timestamp"] == "2025-01-01T00:00:00Z"
    assert len(payload["samples"]) == 2560


@pytest.mark.asyncio
async def test_ingest_does_not_write_metadata_record(client, app, fake_redis):
    """The route must no longer persist a metadata-only spectrogram record."""
    await client.post(
        "/api/data-ingest",
        json=_valid_ingest_body(),
        headers={"X-API-Key": API_KEY},
    )
    store = app.state.store
    specs = await store.get_spectrograms(station_id="det-001", hours=1)
    assert specs == []


@pytest.mark.asyncio
async def test_ingest_envelope_round_trips_through_processor(client, fake_redis):
    """An enqueued envelope must process cleanly through the DSP pipeline.

    Proves the HTTP path and the simulator path produce identical, consumable
    messages: feed a real SR signal, capture the enqueued envelope, and run it
    through process_segment to get a spectrogram payload.
    """
    sample_rate_hz = 256
    duration_s = 10.0
    n = int(sample_rate_hz * duration_s)
    t = np.arange(n) / sample_rate_hz
    sig = np.random.default_rng(0).normal(0.0, 0.5, n)
    for freq, amp in zip((7.83, 14.3, 20.8, 27.3), (10.0, 8.0, 7.0, 6.0), strict=True):
        sig += amp * np.sin(2 * np.pi * freq * t)
    body = {
        "station_id": "det-001",
        "timestamp": "2025-01-01T00:00:00Z",
        "location": {"lat": 37.0, "lon": -3.4},
        "samples": sig.tolist(),
        "sample_rate_hz": sample_rate_hz,
        "segment_duration_s": duration_s,
    }
    resp = await client.post("/api/data-ingest", json=body, headers={"X-API-Key": API_KEY})
    assert resp.status_code == 202

    _stream, fields, _kwargs = fake_redis.adds[0]
    envelope = json.loads(fields["data"])
    processor = StreamProcessor(Settings(jwt_secret="x", api_ingest_key="x", db_password="x"))
    result = processor.process_segment(envelope)
    assert result is not None
    assert result.station_id == "det-001"
    assert len(result.spectrogram) == 1101


@pytest.mark.asyncio
async def test_ingest_valid_tolerance(client, fake_redis):
    """Samples within +-2 of expected should be accepted."""
    resp = await client.post(
        "/api/data-ingest",
        json=_valid_ingest_body(num_samples=2562),
        headers={"X-API-Key": API_KEY},
    )
    assert resp.status_code == 202


@pytest.mark.asyncio
async def test_ingest_invalid_samples_length(client, fake_redis):
    resp = await client.post(
        "/api/data-ingest",
        json=_valid_ingest_body(num_samples=100),
        headers={"X-API-Key": API_KEY},
    )
    assert resp.status_code == 422
    assert "Samples length" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_ingest_missing_api_key(client, fake_redis):
    resp = await client.post(
        "/api/data-ingest",
        json=_valid_ingest_body(),
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_ingest_invalid_api_key(client, fake_redis):
    resp = await client.post(
        "/api/data-ingest",
        json=_valid_ingest_body(),
        headers={"X-API-Key": "wrong-key"},
    )
    assert resp.status_code == 403


@pytest.fixture
def per_station_app(app):
    """Override settings so the app uses a per-station API key map."""
    from earthsync_server.config import Settings, get_settings

    def _settings() -> Settings:
        return Settings(
            jwt_secret="test-jwt-secret-key",
            api_ingest_key="test-api-ingest-key",
            db_password="test-db-password",
            station_api_keys={"det-001": "key-001", "det-002": "key-002"},
        )

    app.dependency_overrides[get_settings] = _settings
    yield app
    app.dependency_overrides.pop(get_settings, None)


@pytest.mark.asyncio
async def test_ingest_per_station_key_matching_station_ok(per_station_app, fake_redis):
    transport_app = per_station_app
    from httpx import ASGITransport, AsyncClient

    transport = ASGITransport(app=transport_app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        resp = await c.post(
            "/api/data-ingest",
            json=_valid_ingest_body(),  # station_id det-001
            headers={"X-API-Key": "key-001"},
        )
    assert resp.status_code == 202


@pytest.mark.asyncio
async def test_ingest_per_station_key_mismatched_station_403(per_station_app, fake_redis):
    from httpx import ASGITransport, AsyncClient

    body = _valid_ingest_body()
    body["station_id"] = "det-002"  # but we authenticate as det-001
    transport = ASGITransport(app=per_station_app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        resp = await c.post(
            "/api/data-ingest",
            json=body,
            headers={"X-API-Key": "key-001"},
        )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_ingest_shared_key_fallback_still_works(per_station_app, fake_redis):
    """Even with a per-station map configured, the shared key spoofs no station."""
    from httpx import ASGITransport, AsyncClient

    transport = ASGITransport(app=per_station_app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        resp = await c.post(
            "/api/data-ingest",
            json=_valid_ingest_body(),
            headers={"X-API-Key": "test-api-ingest-key"},
        )
    assert resp.status_code == 202
