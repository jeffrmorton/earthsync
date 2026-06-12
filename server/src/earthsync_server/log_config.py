"""Structured logging configuration.

Named ``log_config`` (not ``logging``) to avoid shadowing the stdlib
``logging`` module. Calling :func:`configure_logging` switches structlog
from its dev ConsoleRenderer default to single-line JSON output with a
log level and ISO timestamp, matching the documented logging convention.
"""

import structlog


def configure_logging() -> None:
    """Configure structlog to emit JSON logs with level and ISO timestamp."""
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ]
    )
