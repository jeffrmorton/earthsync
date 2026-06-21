"""FastAPI application factory."""

import asyncio
import contextlib
import json
import time
from contextlib import asynccontextmanager
from typing import Any

import redis.asyncio as aioredis
import structlog
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from jwt import DecodeError, ExpiredSignatureError
from jwt import decode as jwt_decode
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from earthsync_server import __version__
from earthsync_server.config import get_settings, validate_production_secrets
from earthsync_server.db.pool import close_pool, create_pool
from earthsync_server.db.schema import initialize_schema
from earthsync_server.db.store import DatabaseStore, MemoryStore
from earthsync_server.log_config import configure_logging
from earthsync_server.middleware.rate_limiter import (
    api_limiter,
    auth_limiter,
    export_limiter,
    ingest_limiter,
)
from earthsync_server.models import DetectedPeak
from earthsync_server.routes import register_routes
from earthsync_server.services.archiver import Archiver
from earthsync_server.services.cross_validator import CrossValidator
from earthsync_server.services.qburst_correlator import QBurstCorrelator
from earthsync_server.services.stream_processor import StreamProcessor

logger = structlog.get_logger()

# Per-client send timeout: a stalled WebSocket peer is treated as dead so it
# cannot block the broadcast loop for every other client.
_WS_SEND_TIMEOUT_S = 5.0

# Subprotocol marker for JWT auth over the WebSocket handshake. Clients connect
# with subprotocols ``["authorization", "<JWT>"]``; the token immediately follows
# the marker. Carrying the token here (rather than in ``?token=``) keeps it out
# of proxy/access logs.
_WS_AUTH_SUBPROTOCOL = "authorization"


def _ws_token_from_subprotocols(subprotocols: list[str]) -> str | None:
    """Extract a JWT from the requested WebSocket subprotocols.

    Returns the value immediately following the ``authorization`` marker, or
    ``None`` if the marker is absent or has no following token.
    """
    if _WS_AUTH_SUBPROTOCOL in subprotocols:
        idx = subprotocols.index(_WS_AUTH_SUBPROTOCOL)
        if idx + 1 < len(subprotocols):
            return subprotocols[idx + 1]
    return None


def _message_timestamp_ms(message: dict) -> int:
    """Extract the measurement timestamp (ms) from a stream message.

    The simulator sends an integer epoch-ms ``timestamp``; the HTTP/firmware
    path sends an ISO-8601 string. Falls back to arrival time only when no
    usable timestamp is present.
    """
    from datetime import datetime  # noqa: PLC0415

    ts = message.get("timestamp")
    if isinstance(ts, (int, float)):
        return int(ts)
    if isinstance(ts, str) and ts:
        with contextlib.suppress(ValueError):
            parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return int(parsed.timestamp() * 1000)
    return int(time.time() * 1000)


@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: PLR0915
    """Manage application lifecycle: DB pool, Redis, and stream consumer."""
    settings = get_settings()
    configure_logging()
    validate_production_secrets(settings)

    # Create asyncpg pool and initialize schema
    pool = await create_pool(
        host=settings.db_host,
        port=settings.db_port,
        user=settings.db_user,
        password=settings.db_password,
        database=settings.db_name,
    )
    await initialize_schema(pool)
    app.state.store = DatabaseStore(pool)
    app.state.db_pool = pool

    # Connect to Redis
    redis_client = aioredis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        password=settings.redis_password or None,
        decode_responses=True,
    )
    await redis_client.ping()  # type: ignore[misc]  # redis-py async stubs
    logger.info("redis_connected", host=settings.redis_host, port=settings.redis_port)
    app.state.redis = redis_client
    app.state.ws_clients = set()

    # Create consumer group (idempotent)
    with contextlib.suppress(Exception):
        await redis_client.xgroup_create(
            "spectrogram_stream", "earthsync_group", id="0", mkstream=True
        )
        logger.info("consumer_group_created", group="earthsync_group")

    # Start stream consumer background task. The Q-burst correlator accumulates
    # per-station transient detections (StreamProcessor step 3b) so the periodic
    # correlation task below can surface inter-station global events.
    correlator = QBurstCorrelator()
    processor = StreamProcessor(settings, correlator=correlator)

    async def consume_stream():
        while True:
            try:
                # redis-py's async stubs type the XREADGROUP response loosely
                # (the entries element is seen as possibly non-iterable), so the
                # dynamic stream payload is annotated explicitly.
                messages: Any = await redis_client.xreadgroup(
                    "earthsync_group",
                    "server-1",
                    {"spectrogram_stream": ">"},
                    count=10,
                    block=3000,
                )
                for _stream_name, entries in messages:
                    for msg_id, fields in entries:
                        try:
                            data = json.loads(fields.get("data", "{}"))
                            # Offload the CPU-bound DSP pipeline off the event
                            # loop. StreamProcessor state is only mutated by this
                            # one task, so one-segment-at-a-time is safe.
                            result = await asyncio.to_thread(processor.process_segment, data)
                            if result:
                                # Store in DataStore, stamping the measurement's
                                # own timestamp (fall back to arrival time only if
                                # the message carries no usable timestamp).
                                store = app.state.store
                                timestamp_ms = _message_timestamp_ms(data)
                                record = {
                                    "station_id": result.station_id,
                                    "timestamp_ms": timestamp_ms,
                                    "location": {
                                        "lat": result.location.lat,
                                        "lon": result.location.lon,
                                    },
                                    "spectrogram": result.spectrogram,
                                    "peaks": [p.model_dump() for p in result.detected_peaks],
                                    "algorithm_version": result.algorithm_version,
                                    "quality_flags": result.quality_flags,
                                    "noise_floor": (
                                        result.noise_floor.model_dump()
                                        if result.noise_floor is not None
                                        else None
                                    ),
                                    "transient_info": result.transient_info.model_dump(),
                                }
                                await store.add_spectrogram(result.station_id, record)
                                if result.detected_peaks:
                                    await store.add_peaks(
                                        result.station_id,
                                        timestamp_ms,
                                        [p.model_dump() for p in result.detected_peaks],
                                    )

                                # Broadcast to WebSocket clients. Snapshot the set
                                # first: the /ws/data handler adds/discards clients
                                # on this same loop between awaits.
                                payload_json = result.model_dump_json()
                                dead: set[WebSocket] = set()
                                for ws in list(app.state.ws_clients):
                                    try:
                                        await asyncio.wait_for(
                                            ws.send_text(payload_json),
                                            timeout=_WS_SEND_TIMEOUT_S,
                                        )
                                    except (Exception, TimeoutError):
                                        dead.add(ws)
                                app.state.ws_clients -= dead

                                logger.debug(
                                    "segment_processed",
                                    station_id=result.station_id,
                                    peaks=len(result.detected_peaks),
                                    ws_clients=len(app.state.ws_clients),
                                )
                        except Exception:
                            logger.exception("process_error", msg_id=msg_id)
                        finally:
                            # Ack unconditionally. The processed record is stored
                            # before broadcast, so at-most-once delivery is fine and
                            # avoids unbounded PEL growth from poison messages.
                            await redis_client.xack("spectrogram_stream", "earthsync_group", msg_id)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("stream_consumer_error")
                await asyncio.sleep(1)

    task = asyncio.create_task(consume_stream())
    logger.info("stream_consumer_started")

    # Start archiver background task
    archiver = Archiver(
        store=app.state.store,
        retention_hours_spec=settings.redis_spec_retention_hours,
        retention_hours_peak=settings.redis_peak_retention_hours,
    )

    cross_validator = CrossValidator()

    async def run_archiver():
        while True:
            try:
                await asyncio.sleep(settings.cleanup_interval_s)
                trimmed = await archiver.archive_cycle()
                if trimmed > 0:
                    logger.info("archiver_trimmed", count=trimmed)
                # Reclaim idle rate-limiter IP buckets to bound memory.
                for limiter in (auth_limiter, ingest_limiter, api_limiter, export_limiter):
                    limiter.sweep()
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("archiver_error")

    async def run_cross_validator():
        while True:
            try:
                await asyncio.sleep(settings.cross_validation_interval_s)
                # Cross-validate peaks from all stations
                for station_id, state in processor.tracked_stations.items():
                    if state:
                        peaks = [DetectedPeak(freq=s["freq"], amp=s["amp"]) for s in state]
                        result = cross_validator.validate_peaks(peaks)
                        await app.state.store.store_cross_validation(station_id, result)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("cross_validator_error")

    async def run_qburst_correlator():
        while True:
            try:
                await asyncio.sleep(settings.qburst_correlation_interval_s)
                # Correlate accumulated per-station Q-burst detections into
                # global events, persist each, then clear the correlator buffer
                # so its memory stays bounded.
                events = correlator.check_global_events()
                for event in events:
                    await app.state.store.store_global_qburst(event)
                    logger.info(
                        "global_qburst_detected",
                        num_stations=event["num_stations"],
                        station_ids=event["station_ids"],
                    )
                correlator.clear_buffer()
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("qburst_correlator_error")

    archiver_task = asyncio.create_task(run_archiver())
    cross_validator_task = asyncio.create_task(run_cross_validator())
    qburst_correlator_task = asyncio.create_task(run_qburst_correlator())
    logger.info("background_services_started")

    yield

    # Shutdown
    task.cancel()
    archiver_task.cancel()
    cross_validator_task.cancel()
    qburst_correlator_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    with contextlib.suppress(asyncio.CancelledError):
        await archiver_task
    with contextlib.suppress(asyncio.CancelledError):
        await cross_validator_task
    with contextlib.suppress(asyncio.CancelledError):
        await qburst_correlator_task
    await redis_client.aclose()
    await close_pool(pool)
    logger.info("shutdown_complete")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="EarthSync Server",
        version=__version__,
        description="Schumann Resonance processing and visualization server",
        lifespan=lifespan,
    )
    app.state.store = MemoryStore()
    app.state.ws_clients = set()
    # Trust X-Forwarded-* only from the configured reverse proxies, so the rate
    # limiter and connection caps see the real client IP rather than nginx's.
    app.add_middleware(
        ProxyHeadersMiddleware,
        trusted_hosts=settings.trusted_proxies,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    register_routes(app)

    @app.websocket("/ws/data")
    async def ws_data(websocket: WebSocket):
        # Optional auth. Preferred: the JWT is carried in the
        # ``Sec-WebSocket-Protocol`` header as ``authorization, <JWT>`` (proxies
        # do not log headers, unlike the query string). Deprecated fallback: the
        # ``?token=<JWT>`` query param (nginx scrubs it from access logs). No
        # token at all is allowed -- the data is public.
        accept_subprotocol: str | None = None
        token = _ws_token_from_subprotocols(websocket.scope.get("subprotocols", []))
        if token is not None:
            accept_subprotocol = _WS_AUTH_SUBPROTOCOL
        else:
            token = websocket.query_params.get("token")
        if token:
            try:
                settings = get_settings()
                jwt_decode(token, settings.jwt_secret, algorithms=["HS256"])
            except (ExpiredSignatureError, DecodeError):
                await websocket.close(code=4001, reason="Invalid token")
                return
        # Bound concurrent connections to prevent memory/CPU-amplification DoS.
        if len(app.state.ws_clients) >= get_settings().max_ws_clients:
            await websocket.close(code=1013, reason="Server at capacity")
            logger.warning("ws_capacity_reached", total=len(app.state.ws_clients))
            return
        # If no token provided, allow anonymous (backward compatible). Echo the
        # negotiated subprotocol so subprotocol-auth clients complete the handshake.
        await websocket.accept(subprotocol=accept_subprotocol)
        app.state.ws_clients.add(websocket)
        logger.info("ws_client_connected", total=len(app.state.ws_clients))
        try:
            while True:
                await websocket.receive_text()  # Keep connection alive
        except WebSocketDisconnect:
            pass
        finally:
            app.state.ws_clients.discard(websocket)
            logger.info("ws_client_disconnected", total=len(app.state.ws_clients))

    return app
