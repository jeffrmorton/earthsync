"""Detector calibration endpoints."""

from fastapi import APIRouter, Depends, Request

from earthsync_server.middleware.auth import enforce_station_match, require_api_key, require_jwt
from earthsync_server.models import CalibrationData

router = APIRouter()


@router.put("/{station_id}/calibration")
async def update_calibration(
    station_id: str,
    request: Request,
    body: CalibrationData,
    authenticated_station: str | None = Depends(require_api_key),
) -> dict:
    """Upload or update calibration data for a station.

    The payload is validated against :class:`CalibrationData` (bounded fields,
    no extra keys). When authenticated with a per-station key, the path
    ``station_id`` must match the key's bound station (anti-spoofing).
    """
    enforce_station_match(authenticated_station, station_id)
    store = request.app.state.store
    await store.set_calibration(station_id, body.model_dump(exclude_none=True))
    return {"station_id": station_id, "status": "updated"}


@router.get("/{station_id}/calibration")
async def get_calibration(
    station_id: str,
    request: Request,
    _claims: dict = Depends(require_jwt),  # noqa: B008
) -> dict:
    """Retrieve calibration state for a station."""
    store = request.app.state.store
    result = await store.get_calibration(station_id)
    return result if result is not None else {}


@router.get("/{station_id}/quality")
async def get_quality(
    station_id: str,
    request: Request,
    _claims: dict = Depends(require_jwt),  # noqa: B008
) -> dict:
    """Return quality metrics summary for a station."""
    store = request.app.state.store
    return await store.get_quality(station_id)
