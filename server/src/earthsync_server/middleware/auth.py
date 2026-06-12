"""Authentication dependencies for FastAPI route handlers."""

import hmac
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from jwt import DecodeError, ExpiredSignatureError, decode

from earthsync_server.config import Settings, get_settings


async def require_jwt(
    authorization: Annotated[str, Header()],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict:
    """Validate JWT Bearer token and return decoded payload.

    Raises 401 on missing/invalid/expired token.
    """
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header",
        )
    token = authorization.removeprefix("Bearer ")
    try:
        return decode(token, settings.jwt_secret, algorithms=["HS256"])
    except ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
        ) from exc
    except DecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        ) from exc


async def require_api_key(
    x_api_key: Annotated[str, Header()],
    settings: Annotated[Settings, Depends(get_settings)],
) -> str | None:
    """Validate X-API-Key header and resolve it to a station identity.

    Resolution order:

    1. If a per-station key map is configured and the supplied key matches one
       of its entries, return that entry's ``station_id`` -- the request is bound
       to that station and may only act on it (see :func:`enforce_station_match`).
    2. Otherwise, if the supplied key equals the shared ``api_ingest_key``,
       return ``None`` -- a valid but station-unbound (migration-fallback) key.
    3. Otherwise raise 403.

    Returns the bound ``station_id`` (per-station key) or ``None`` (shared key).
    Raises 403 on mismatch, 422 on missing header.
    """
    for station_id, key in settings.station_api_keys.items():
        if hmac.compare_digest(x_api_key, key):
            return station_id
    if hmac.compare_digest(x_api_key, settings.api_ingest_key):
        return None
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Invalid API key",
    )


def enforce_station_match(authenticated_station: str | None, requested_station_id: str) -> None:
    """Reject cross-station spoofing for per-station keys.

    ``authenticated_station`` is the station bound to the API key (from
    :func:`require_api_key`), or ``None`` for the shared fallback key. When a key
    is bound to a station, the request's path/body ``station_id`` must match it.

    Raises:
        HTTPException: 403 if a per-station key is used for a different station.
    """
    if authenticated_station is not None and authenticated_station != requested_station_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"API key is bound to station '{authenticated_station}' and "
                f"may not act on station '{requested_station_id}'"
            ),
        )
