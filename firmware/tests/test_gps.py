"""Tests for earthsync_station.gps."""

from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest
from earthsync_station.gps import GPSD, MockGPS


class TestMockGPS:
    def test_get_time_returns_datetime(self):
        gps = MockGPS()
        t = gps.get_time()
        assert isinstance(t, datetime)
        assert t.tzinfo is not None

    def test_is_synchronized_default_true(self):
        gps = MockGPS()
        assert gps.is_synchronized() is True

    def test_is_synchronized_false(self):
        gps = MockGPS(synchronized=False)
        assert gps.is_synchronized() is False

    def test_close_no_error(self):
        gps = MockGPS()
        gps.close()  # Should not raise


class TestGPSD:
    def test_init_defaults(self):
        gpsd = GPSD()
        assert gpsd._host == "localhost"
        assert gpsd._port == 2947
        assert gpsd._session is None

    def test_init_custom(self):
        gpsd = GPSD(host="192.168.1.1", port=3000)
        assert gpsd._host == "192.168.1.1"
        assert gpsd._port == 3000

    def test_get_time_import_error(self):
        """When gps module is not installed, get_time raises RuntimeError."""
        gpsd = GPSD()
        with (
            patch.dict("sys.modules", {"gps": None}),
            pytest.raises(RuntimeError, match="gps module not available"),
        ):
            gpsd.get_time()

    def test_get_time_with_valid_fix(self):
        """When gpsd returns a valid 2D/3D fix, get_time returns that time."""
        mock_gps_module = MagicMock()
        mock_gps_module.WATCH_ENABLE = 1

        mock_session = MagicMock()
        mock_session.fix.mode = 3
        mock_session.fix.time = "2026-03-28T12:00:00+00:00"

        mock_gps_module.gps.return_value = mock_session

        gpsd = GPSD()
        with patch.dict("sys.modules", {"gps": mock_gps_module}):
            t = gpsd.get_time()

        assert isinstance(t, datetime)
        assert t.year == 2026

    def test_get_time_no_fix_raises(self):
        """When gpsd has no fix, get_time raises rather than substituting system time."""
        mock_gps_module = MagicMock()
        mock_gps_module.WATCH_ENABLE = 1

        mock_session = MagicMock()
        mock_session.fix.mode = 1  # no fix
        mock_session.fix.time = ""

        mock_gps_module.gps.return_value = mock_session

        gpsd = GPSD()
        with (
            patch.dict("sys.modules", {"gps": mock_gps_module}),
            pytest.raises(RuntimeError, match="no GPS fix"),
        ):
            gpsd.get_time()

    def test_get_time_fix_mode_ok_but_no_time_raises(self):
        """A fix mode without a time value is not considered a valid fix."""
        mock_gps_module = MagicMock()
        mock_gps_module.WATCH_ENABLE = 1

        mock_session = MagicMock()
        mock_session.fix.mode = 2
        mock_session.fix.time = ""

        mock_gps_module.gps.return_value = mock_session

        gpsd = GPSD()
        with (
            patch.dict("sys.modules", {"gps": mock_gps_module}),
            pytest.raises(RuntimeError, match="no GPS fix"),
        ):
            gpsd.get_time()

    def test_is_synchronized_true_with_fix(self):
        """is_synchronized returns True only with an actual 2D/3D fix and time."""
        mock_gps_module = MagicMock()
        mock_gps_module.WATCH_ENABLE = 1

        mock_session = MagicMock()
        mock_session.fix.mode = 2
        mock_session.fix.time = "2026-03-28T12:00:00+00:00"
        mock_gps_module.gps.return_value = mock_session

        gpsd = GPSD()
        with patch.dict("sys.modules", {"gps": mock_gps_module}):
            assert gpsd.is_synchronized() is True

    def test_is_synchronized_false_without_fix(self):
        """is_synchronized returns False when there is no fix (mode < 2)."""
        mock_gps_module = MagicMock()
        mock_gps_module.WATCH_ENABLE = 1

        mock_session = MagicMock()
        mock_session.fix.mode = 0  # only VERSION/SKY reports, no fix yet
        mock_session.fix.time = ""
        mock_gps_module.gps.return_value = mock_session

        gpsd = GPSD()
        with patch.dict("sys.modules", {"gps": mock_gps_module}):
            assert gpsd.is_synchronized() is False

    def test_is_synchronized_false_on_import_error(self):
        """is_synchronized returns False when the gps module is unavailable."""
        gpsd = GPSD()
        with patch.dict("sys.modules", {"gps": None}):
            assert gpsd.is_synchronized() is False

    def test_is_synchronized_false_on_session_error(self):
        """is_synchronized returns False when session.next() raises."""
        mock_gps_module = MagicMock()
        mock_gps_module.WATCH_ENABLE = 1

        mock_session = MagicMock()
        mock_session.next.side_effect = OSError("gpsd connection lost")
        mock_gps_module.gps.return_value = mock_session

        gpsd = GPSD()
        with patch.dict("sys.modules", {"gps": mock_gps_module}):
            assert gpsd.is_synchronized() is False

    def test_has_fix_false_without_session(self):
        """_has_fix returns False when no session has been opened."""
        gpsd = GPSD()
        assert gpsd._has_fix() is False

    def test_has_fix_false_when_fix_attr_missing(self):
        """_has_fix returns False when the session exposes no fix object."""
        gpsd = GPSD()

        class _NoFix:
            fix = None

        gpsd._session = _NoFix()
        assert gpsd._has_fix() is False

    def test_close_with_session(self):
        """close() closes the session and sets it to None."""
        gpsd = GPSD()
        mock_session = MagicMock()
        gpsd._session = mock_session
        gpsd.close()
        mock_session.close.assert_called_once()
        assert gpsd._session is None

    def test_close_without_session(self):
        """close() with no session does not raise."""
        gpsd = GPSD()
        assert gpsd._session is None
        gpsd.close()  # Should not raise
        assert gpsd._session is None

    def test_get_time_reuses_session(self):
        """Second call to get_time reuses the existing session."""
        mock_gps_module = MagicMock()
        mock_gps_module.WATCH_ENABLE = 1

        mock_session = MagicMock()
        mock_session.fix.mode = 3
        mock_session.fix.time = "2026-03-28T12:00:00+00:00"
        mock_gps_module.gps.return_value = mock_session

        gpsd = GPSD()
        with patch.dict("sys.modules", {"gps": mock_gps_module}):
            gpsd.get_time()
            gpsd.get_time()

        # gps.gps() should only be called once since session is reused
        mock_gps_module.gps.assert_called_once()
