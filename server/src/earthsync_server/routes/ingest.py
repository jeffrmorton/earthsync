"""Data ingestion endpoint.

The HTTP/firmware upload path converges with the simulator/LAN path: a
validated payload is enqueued onto the same Redis stream
(``spectrogram_stream``) in the same JSON envelope the StreamProcessor
consumes, so both paths run through the one DSP pipeline.
"""

import json

from fastapi import APIRouter, Depends, HTTPException, Request, status

from earthsync_server.middleware.auth import enforce_station_match, require_api_key
from earthsync_server.middleware.rate_limiter import ingest_limiter
from earthsync_server.models import IngestRequest

router = APIRouter()

#: Name of the Redis stream the StreamProcessor consumes (shared with the
#: simulator). Kept in sync with app.py's consumer group registration.
SPECTROGRAM_STREAM = "spectrogram_stream"


@router.post("/api/data-ingest", status_code=status.HTTP_202_ACCEPTED)
async def ingest_data(
    body: IngestRequest,
    request: Request,
    authenticated_station: str | None = Depends(require_api_key),
) -> dict:
    """Accept raw station data and enqueue it for DSP processing.

    Validates that samples length is consistent with sample_rate * segment_duration (+-2),
    then enqueues the payload onto ``spectrogram_stream`` in the simulator's
    envelope so the StreamProcessor processes it identically to LAN-published data.

    When authenticated with a per-station key, the body ``station_id`` must match
    the key's bound station (anti-spoofing); the shared key may submit any station.
    """
    enforce_station_match(authenticated_station, body.station_id)
    ingest_limiter.check(request)
    expected = body.sample_rate_hz * body.segment_duration_s
    if abs(len(body.samples) - expected) > 2:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Samples length {len(body.samples)} does not match "
                f"expected {expected} (sample_rate * segment_duration, tolerance +-2)"
            ),
        )
    payload = {
        "station_id": body.station_id,
        "timestamp": body.timestamp,
        "location": body.location.model_dump(),
        "sample_rate_hz": body.sample_rate_hz,
        "segment_duration_s": body.segment_duration_s,
        "samples": body.samples,
        "metadata": body.metadata,
    }
    redis_client = request.app.state.redis
    await redis_client.xadd(
        SPECTROGRAM_STREAM,
        {"data": json.dumps(payload)},
        maxlen=1000,
        approximate=True,
    )
    return {"status": "accepted", "station_id": body.station_id}
