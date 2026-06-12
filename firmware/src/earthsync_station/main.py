"""EarthSync Station — main acquisition loop."""

import asyncio
import contextlib
import signal
from datetime import UTC, datetime

import structlog

from earthsync_station.adc import (
    ADS1256,
    ADS1263,
    ADCInterface,
    MockADC,
    SoundCardADC,
    SymmetricResearchADC,
)
from earthsync_station.config import StationSettings, get_settings
from earthsync_station.gps import GPSD, GPSInterface, MockGPS
from earthsync_station.uploader import Uploader

logger = structlog.get_logger()

_ADC_FACTORIES: dict[str, type[ADCInterface]] = {
    "ads1256": ADS1256,
    "ads1263": ADS1263,
    "soundcard": SoundCardADC,
    "symmetric_research": SymmetricResearchADC,
    "mock": MockADC,
}


def create_adc(settings: StationSettings) -> ADCInterface:
    """Create ADC instance based on configuration."""
    cls = _ADC_FACTORIES.get(settings.adc_type)
    if cls is None:
        raise ValueError(
            f"Unknown ADC type: {settings.adc_type!r}. Valid: {', '.join(_ADC_FACTORIES)}"
        )
    return cls()


class Station:
    """Core acquisition loop: read ADC, timestamp via GPS, upload."""

    def __init__(
        self,
        adc: ADCInterface,
        gps: GPSInterface,
        uploader: Uploader,
        config=None,
    ):
        self._settings = config or get_settings()
        self._adc = adc
        self._gps = gps
        self._uploader = uploader
        self._running = False

    async def run(self) -> None:
        """Start the acquisition loop."""
        self._adc.configure(self._settings.sample_rate_hz, self._settings.adc_gain)
        self._running = True
        logger.info("station_started", station_id=self._settings.station_id)

        loop = asyncio.get_running_loop()
        while self._running:
            try:
                start = loop.time()
                n_samples = int(self._settings.sample_rate_hz * self._settings.segment_duration_s)
                # Capture the timestamp BEFORE acquisition so it marks the
                # segment start (read_samples blocks for ~segment_duration_s on
                # real hardware).
                timestamp = (
                    self._gps.get_time() if self._gps.is_synchronized() else datetime.now(UTC)
                )
                samples = self._adc.read_samples(n_samples)

                payload = {
                    "station_id": self._settings.station_id,
                    "timestamp": timestamp.isoformat(),
                    "location": {
                        "lat": self._settings.latitude,
                        "lon": self._settings.longitude,
                    },
                    "samples": samples.tolist(),
                    "sample_rate_hz": self._settings.sample_rate_hz,
                    "segment_duration_s": self._settings.segment_duration_s,
                    "sensor_type": self._settings.sensor_type,
                    "metadata": {"adc_gain": self._settings.adc_gain},
                }

                await self._uploader.upload(payload)
                # Pace by elapsed time: read_samples already consumes most of a
                # segment on real hardware, so only sleep for the remainder to
                # avoid a 50% duty cycle that silently drops every other segment.
                elapsed = loop.time() - start
                await asyncio.sleep(max(0.0, self._settings.segment_duration_s - elapsed))
            except Exception:
                logger.exception("acquisition_error")
                await asyncio.sleep(1.0)

    def stop(self) -> None:
        """Stop the acquisition loop and release hardware."""
        self._running = False
        self._adc.close()
        self._gps.close()
        logger.info("station_stopped")


def _configure_logging(level_name: str) -> None:
    """Configure structlog for the firmware process."""
    import logging  # noqa: PLC0415

    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, level_name.upper(), logging.INFO)
        ),
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
    )


async def _run(station: Station) -> None:
    """Run a station until SIGINT/SIGTERM requests shutdown."""
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, station.stop)
    await station.run()


def main() -> None:
    """CLI entry point: wire hardware from config and run the acquisition loop."""
    settings = get_settings()
    _configure_logging(settings.log_level)

    adc = create_adc(settings)
    gps: GPSInterface = GPSD() if settings.gps_enabled else MockGPS()
    uploader = Uploader(
        settings.server_url,
        settings.api_key,
        settings.upload_retry_max,
        settings.upload_retry_delay_s,
    )
    station = Station(adc, gps, uploader, config=settings)

    try:
        asyncio.run(_run(station))
    except KeyboardInterrupt:
        station.stop()


if __name__ == "__main__":
    main()
