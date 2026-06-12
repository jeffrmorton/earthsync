"""Application configuration via environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings

# Secrets that ship as compose defaults / common placeholders. Booting with any
# of these means an operator forgot to set a real secret, so we fail fast.
_KNOWN_DEFAULT_SECRETS = frozenset(
    {
        "change-me-in-production-32chars!",
        "changeme-in-production",
        "password",
        "changeme",
        "secret",
        "test-jwt-secret-key",
        "test-api-ingest-key",
    }
)
_MIN_SECRET_BYTES = 32


class Settings(BaseSettings):
    """EarthSync server settings loaded from EARTHSYNC_-prefixed env vars."""

    model_config = {"env_prefix": "EARTHSYNC_"}

    # --- Server ---
    port: int = 8000
    cors_origins: list[str] = ["http://localhost:5173"]
    jwt_secret: str  # via EARTHSYNC_JWT_SECRET
    api_ingest_key: str  # via EARTHSYNC_API_INGEST_KEY
    # Optional per-station ingest keys as a {station_id: api_key} map (set via
    # EARTHSYNC_STATION_API_KEYS as a JSON object). When non-empty, a request
    # authenticated with one of these keys is bound to that station_id and may
    # only ingest/calibrate that station. The shared ``api_ingest_key`` remains a
    # backward-compatible fallback that is not bound to any station.
    station_api_keys: dict[str, str] = {}
    jwt_expiration_hours: int = 1
    max_ws_clients: int = 100
    # CIDRs/IPs of trusted reverse proxies allowed to set X-Forwarded-For.
    trusted_proxies: list[str] = ["127.0.0.1", "::1"]

    # --- Redis ---
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_password: str = ""

    # --- PostgreSQL ---
    db_host: str = "localhost"
    db_port: int = 5432
    db_user: str = "earthsync"
    db_password: str  # via EARTHSYNC_DB_PASSWORD
    db_name: str = "earthsync"

    # --- DSP ---
    display_frequency_points: int = 1101
    display_frequency_max_hz: float = 55.0
    lorentzian_max_modes: int = 5
    lorentzian_max_iterations: int = 5000

    # --- Peak detection ---
    peak_smoothing_window: int = 5
    peak_prominence_factor: float = 1.5
    peak_min_distance_hz: float = 1.0
    peak_absolute_threshold: float = 0.0
    peak_tracking_freq_tolerance_hz: float = 0.5
    sr_band_filtering: bool = True

    # --- Multitaper ---
    use_multitaper: bool = False
    multitaper_nw: float = 3.0
    multitaper_n_tapers: int = 5

    # --- Quality ---
    snr_noise_halfwidth_hz: float = 2.0
    snr_exclusion_halfwidth_hz: float = 0.3
    mains_freq: list[float] = [50.0, 60.0]
    mains_ratio_threshold: float = 10.0
    clipping_threshold_fraction: float = 0.995

    # --- Retention ---
    redis_spec_retention_hours: int = 24
    redis_peak_retention_hours: int = 72
    cleanup_interval_s: int = 3600
    cross_validation_interval_s: int = 3600
    qburst_correlation_interval_s: int = 60

    # --- Spectral ---
    spectral_buffer_size: int = 12


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()  # type: ignore[call-arg]  # fields populated from env


def validate_production_secrets(settings: Settings) -> None:
    """Reject known-default or too-short secrets before serving traffic.

    Called from the application lifespan (production startup) rather than
    ``create_app()`` so the in-memory unit-test app can use short fixtures.

    Raises:
        RuntimeError: if any secret is a known placeholder or shorter than
            32 bytes.
    """
    checks = {
        "EARTHSYNC_JWT_SECRET": settings.jwt_secret,
        "EARTHSYNC_API_INGEST_KEY": settings.api_ingest_key,
        "EARTHSYNC_DB_PASSWORD": settings.db_password,
    }
    for name, value in checks.items():
        if value in _KNOWN_DEFAULT_SECRETS:
            raise RuntimeError(
                f"{name} is set to a known default/placeholder value. "
                "Generate a unique secret (e.g. `openssl rand -hex 32`)."
            )
        if len(value.encode("utf-8")) < _MIN_SECRET_BYTES:
            raise RuntimeError(
                f"{name} must be at least {_MIN_SECRET_BYTES} bytes long; "
                "generate one with `openssl rand -hex 32`."
            )
