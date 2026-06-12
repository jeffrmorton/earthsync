"""GPS PPS timing via gpsd."""
# pyright: reportMissingImports=false

from abc import ABC, abstractmethod
from datetime import UTC, datetime

# Minimum gpsd fix mode that represents an actual position fix (2 = 2D, 3 = 3D).
# Mode 0 = no mode value, 1 = no fix.
_FIX_MODE_2D = 2


class GPSInterface(ABC):
    """Abstract GPS interface for testability."""

    @abstractmethod
    def get_time(self) -> datetime: ...

    @abstractmethod
    def is_synchronized(self) -> bool: ...

    @abstractmethod
    def close(self) -> None: ...


class GPSD(GPSInterface):
    """GPS timing via gpsd daemon."""

    def __init__(self, host: str = "localhost", port: int = 2947):
        self._host = host
        self._port = port
        self._session = None

    def _ensure_session(self):
        import gps  # noqa: PLC0415

        if self._session is None:
            self._session = gps.gps(
                host=self._host,
                port=self._port,
                mode=gps.WATCH_ENABLE,
            )
        return self._session

    def _has_fix(self) -> bool:
        """Return True only when the session reports an actual 2D/3D fix with time."""
        session = self._session
        if session is None:
            return False
        fix = getattr(session, "fix", None)
        if fix is None:
            return False
        mode = getattr(fix, "mode", 0) or 0
        fix_time = getattr(fix, "time", None)
        return mode >= _FIX_MODE_2D and bool(fix_time)

    def get_time(self) -> datetime:
        """Return the GPS fix time.

        Raises:
            RuntimeError: if the gps module is unavailable or there is no fix.
                The caller is responsible for any system-clock fallback so that
                non-GPS timestamps are never silently labelled as GPS-synced.
        """
        try:
            session = self._ensure_session()
        except ImportError as err:
            raise RuntimeError("gps module not available — install gpsd-py3") from err
        session.next()
        if self._has_fix():
            return datetime.fromisoformat(str(session.fix.time))
        raise RuntimeError("no GPS fix available")

    def is_synchronized(self) -> bool:
        """Return True only when gpsd reports an actual 2D/3D fix with a time."""
        try:
            session = self._ensure_session()
        except ImportError:
            return False
        try:
            session.next()
        except Exception:
            return False
        return self._has_fix()

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None


class MockGPS(GPSInterface):
    """Mock GPS for testing."""

    def __init__(self, synchronized: bool = True):
        self._synchronized = synchronized

    def get_time(self) -> datetime:
        return datetime.now(UTC)

    def is_synchronized(self) -> bool:
        return self._synchronized

    def close(self) -> None:
        pass
