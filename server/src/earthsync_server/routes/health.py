"""Health check endpoint."""

from fastapi import APIRouter

from earthsync_server import __version__

router = APIRouter()


@router.get("/health")
async def health_check() -> dict:
    """Health check -- returns server status and version."""
    return {"status": "ok", "version": __version__}
