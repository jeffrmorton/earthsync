"""Public (unauthenticated) endpoints."""

from fastapi import APIRouter, Query, Request

from earthsync_server.middleware.rate_limiter import api_limiter

router = APIRouter()


@router.get("/stations")
async def list_stations(request: Request) -> list:
    """Return list of active stations."""
    api_limiter.check(request)
    store = request.app.state.store
    return await store.get_stations()


@router.get("/stations/{station_id}/peaks")
async def station_peaks(station_id: str, request: Request) -> list:
    """Return recent peaks for a station."""
    api_limiter.check(request)
    store = request.app.state.store
    return await store.get_peaks(station_id=station_id)


@router.get("/stations/{station_id}/latest")
async def station_latest(station_id: str, request: Request) -> dict:
    """Return the latest processed data for a station."""
    api_limiter.check(request)
    store = request.app.state.store
    return await store.get_latest(station_id)


@router.get("/qbursts")
async def get_global_qbursts(
    request: Request,
    hours: int = Query(default=24, ge=1, le=168),
) -> list:
    """Return global Q-burst events within the time window (max 7 days)."""
    api_limiter.check(request)
    store = request.app.state.store
    return await store.get_global_qbursts(hours=hours)
