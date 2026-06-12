"""Tests for earthsync_station.main (Station class)."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from earthsync_station.adc import MockADC
from earthsync_station.config import StationSettings
from earthsync_station.gps import MockGPS
from earthsync_station.main import Station
from earthsync_station.uploader import Uploader


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("EARTHSYNC_STATION_STATION_ID", "test-station")
    monkeypatch.setenv("EARTHSYNC_STATION_API_KEY", "test-key")
    monkeypatch.setenv("EARTHSYNC_STATION_SEGMENT_DURATION_S", "0.1")
    return StationSettings()


@pytest.fixture
def adc():
    return MockADC()


@pytest.fixture
def gps():
    return MockGPS()


@pytest.fixture
def uploader():
    return MagicMock(spec=Uploader)


class TestStationInit:
    def test_init_with_config(self, adc, gps, uploader, settings):
        station = Station(adc, gps, uploader, config=settings)
        assert station._adc is adc
        assert station._gps is gps
        assert station._uploader is uploader
        assert station._settings is settings
        assert station._running is False

    def test_init_default_config(self, adc, gps, uploader, monkeypatch):
        """Station uses get_settings() when no config is passed."""
        monkeypatch.setenv("EARTHSYNC_STATION_STATION_ID", "default-cfg")
        monkeypatch.setenv("EARTHSYNC_STATION_API_KEY", "default-key")
        from earthsync_station.config import get_settings

        get_settings.cache_clear()
        station = Station(adc, gps, uploader)
        assert station._settings.station_id == "default-cfg"
        get_settings.cache_clear()


class TestStationStop:
    def test_stop_sets_running_false(self, adc, gps, uploader, settings):
        station = Station(adc, gps, uploader, config=settings)
        station._running = True
        station.stop()
        assert station._running is False

    def test_stop_closes_adc_and_gps(self, settings):
        adc = MagicMock()
        gps = MagicMock()
        uploader = MagicMock(spec=Uploader)
        station = Station(adc, gps, uploader, config=settings)
        station.stop()
        adc.close.assert_called_once()
        gps.close.assert_called_once()


class TestStationRun:
    @pytest.mark.asyncio
    async def test_run_uploads_payload(self, adc, gps, settings):
        """Station.run() reads ADC, gets GPS time, and uploads."""
        adc.configure(256, 1)
        uploader = MagicMock(spec=Uploader)
        uploader.upload = AsyncMock(return_value=True)

        station = Station(adc, gps, uploader, config=settings)

        async def stop_after_one_iteration():
            # Let the loop run one iteration then stop
            await asyncio.sleep(0.05)
            station.stop()

        task = asyncio.create_task(stop_after_one_iteration())
        await station.run()
        await task

        uploader.upload.assert_called()
        call_args = uploader.upload.call_args[0][0]
        assert call_args["station_id"] == "test-station"
        assert "samples" in call_args
        assert call_args["sample_rate_hz"] == 256
        assert "timestamp" in call_args
        assert "location" in call_args

    @pytest.mark.asyncio
    async def test_run_uses_utc_when_gps_unsynchronized(self, adc, settings):
        """When GPS is not synchronized, Station uses datetime.now(UTC)."""
        adc.configure(256, 1)
        gps = MockGPS(synchronized=False)
        uploader = MagicMock(spec=Uploader)
        uploader.upload = AsyncMock(return_value=True)

        station = Station(adc, gps, uploader, config=settings)

        async def stop_after_one_iteration():
            await asyncio.sleep(0.05)
            station.stop()

        task = asyncio.create_task(stop_after_one_iteration())
        await station.run()
        await task

        uploader.upload.assert_called()

    @pytest.mark.asyncio
    async def test_run_handles_exception(self, settings):
        """Station.run() catches and logs exceptions, continues running."""
        adc = MagicMock()
        adc.configure = MagicMock()
        adc.read_samples = MagicMock(side_effect=RuntimeError("adc error"))

        gps = MockGPS()
        uploader = MagicMock(spec=Uploader)
        uploader.upload = AsyncMock()

        station = Station(adc, gps, uploader, config=settings)

        call_count = 0

        def counting_read(n):
            nonlocal call_count
            call_count += 1
            if call_count >= 2:
                station.stop()
            raise RuntimeError("adc error")

        adc.read_samples = counting_read

        await station.run()
        # The loop should have run at least twice before stopping
        assert call_count >= 2
        # upload should never have been called since read_samples always fails
        uploader.upload.assert_not_called()


class TestStationPacing:
    @pytest.mark.asyncio
    async def test_run_sleeps_only_for_remaining_segment_time(self, settings, monkeypatch):
        """Sleep is paced by elapsed time, not a full extra segment duration."""
        from earthsync_station.main import Station

        adc = MagicMock()
        adc.configure = MagicMock()
        adc.read_samples = MagicMock(return_value=__import__("numpy").zeros(10))
        gps = MockGPS()
        uploader = MagicMock(spec=Uploader)
        uploader.upload = AsyncMock(return_value=True)

        station = Station(adc, gps, uploader, config=settings)

        sleeps: list[float] = []
        real_sleep = asyncio.sleep

        async def recording_sleep(seconds):
            sleeps.append(seconds)
            station.stop()
            await real_sleep(0)

        monkeypatch.setattr("earthsync_station.main.asyncio.sleep", recording_sleep)
        await station.run()

        assert sleeps
        # segment_duration_s is 0.1; the paced sleep must be <= that (elapsed is
        # subtracted), never a full extra 0.1 on top of acquisition.
        assert sleeps[0] <= settings.segment_duration_s


class TestMainEntrypoint:
    def test_main_runs_station(self, monkeypatch):
        """main() wires hardware, configures logging, and runs the station loop."""
        import earthsync_station.main as main_mod

        monkeypatch.setenv("EARTHSYNC_STATION_STATION_ID", "entry-station")
        monkeypatch.setenv("EARTHSYNC_STATION_API_KEY", "entry-key")
        monkeypatch.setenv("EARTHSYNC_STATION_ADC_TYPE", "mock")
        monkeypatch.setenv("EARTHSYNC_STATION_GPS_ENABLED", "false")
        from earthsync_station.config import get_settings

        get_settings.cache_clear()

        ran = {"called": False}

        async def fake_run(self):
            ran["called"] = True

        monkeypatch.setattr(main_mod.Station, "run", fake_run)
        main_mod.main()
        assert ran["called"] is True
        get_settings.cache_clear()

    def test_main_handles_keyboard_interrupt(self, monkeypatch):
        """A KeyboardInterrupt during the run stops the station cleanly."""
        import earthsync_station.main as main_mod

        monkeypatch.setenv("EARTHSYNC_STATION_STATION_ID", "kb-station")
        monkeypatch.setenv("EARTHSYNC_STATION_API_KEY", "kb-key")
        monkeypatch.setenv("EARTHSYNC_STATION_ADC_TYPE", "mock")
        monkeypatch.setenv("EARTHSYNC_STATION_GPS_ENABLED", "false")
        from earthsync_station.config import get_settings

        get_settings.cache_clear()

        stopped = {"called": False}

        def fake_stop(self):
            stopped["called"] = True

        def raise_kbi(coro):
            coro.close()  # avoid "coroutine never awaited" warning
            raise KeyboardInterrupt

        monkeypatch.setattr(main_mod.Station, "stop", fake_stop)
        monkeypatch.setattr(main_mod.asyncio, "run", raise_kbi)
        main_mod.main()
        assert stopped["called"] is True
        get_settings.cache_clear()

    def test_dunder_main_guard(self, monkeypatch):
        """Cover the ``if __name__ == '__main__': main()`` guard line."""
        import runpy

        monkeypatch.setenv("EARTHSYNC_STATION_STATION_ID", "guard-station")
        monkeypatch.setenv("EARTHSYNC_STATION_API_KEY", "guard-key")
        monkeypatch.setenv("EARTHSYNC_STATION_ADC_TYPE", "mock")
        monkeypatch.setenv("EARTHSYNC_STATION_GPS_ENABLED", "false")
        from earthsync_station.config import get_settings

        get_settings.cache_clear()
        with patch("asyncio.run"):
            runpy.run_module("earthsync_station.main", run_name="__main__", alter_sys=False)
        get_settings.cache_clear()

    def test_run_registers_signal_handlers(self, monkeypatch):
        """_run installs SIGINT/SIGTERM handlers that stop the station."""
        import signal as signal_mod

        import earthsync_station.main as main_mod

        monkeypatch.setenv("EARTHSYNC_STATION_STATION_ID", "sig-station")
        monkeypatch.setenv("EARTHSYNC_STATION_API_KEY", "sig-key")
        settings = StationSettings()
        station = Station(MockADC(), MockGPS(), MagicMock(spec=Uploader), config=settings)
        station.run = AsyncMock()  # type: ignore[method-assign]

        registered = []

        class _Loop:
            def add_signal_handler(self, sig, handler):
                registered.append(sig)

            def time(self):
                return 0.0

        def _fake_loop():
            return _Loop()

        monkeypatch.setattr(main_mod.asyncio, "get_running_loop", _fake_loop)
        asyncio.run(main_mod._run(station))

        assert signal_mod.SIGINT in registered
        assert signal_mod.SIGTERM in registered

    def test_main_uses_gpsd_when_enabled(self, monkeypatch):
        """When gps_enabled, main() constructs a GPSD (not MockGPS)."""
        import earthsync_station.main as main_mod
        from earthsync_station.gps import GPSD

        monkeypatch.setenv("EARTHSYNC_STATION_STATION_ID", "gps-station")
        monkeypatch.setenv("EARTHSYNC_STATION_API_KEY", "gps-key")
        monkeypatch.setenv("EARTHSYNC_STATION_ADC_TYPE", "mock")
        monkeypatch.setenv("EARTHSYNC_STATION_GPS_ENABLED", "true")
        from earthsync_station.config import get_settings

        get_settings.cache_clear()

        captured = {}

        original_init = main_mod.Station.__init__

        def capturing_init(self, adc, gps, uploader, config=None):
            captured["gps"] = gps
            original_init(self, adc, gps, uploader, config=config)

        async def fake_run(self):
            pass

        monkeypatch.setattr(main_mod.Station, "__init__", capturing_init)
        monkeypatch.setattr(main_mod.Station, "run", fake_run)
        main_mod.main()
        assert isinstance(captured["gps"], GPSD)
        get_settings.cache_clear()
