"""Tests for structlog JSON logging configuration."""

import json

import structlog
from earthsync_server.log_config import configure_logging


def test_configure_logging_emits_json(capsys):
    """configure_logging() makes structlog emit single-line JSON with level + timestamp."""
    configure_logging()
    log = structlog.get_logger()
    log.info("test_event", foo="bar")
    captured = capsys.readouterr()
    line = captured.out.strip().splitlines()[-1]
    payload = json.loads(line)
    assert payload["event"] == "test_event"
    assert payload["foo"] == "bar"
    assert payload["level"] == "info"
    assert "timestamp" in payload


def test_configure_logging_is_idempotent(capsys):
    """Calling configure_logging() twice does not raise and keeps JSON output."""
    configure_logging()
    configure_logging()
    log = structlog.get_logger()
    log.warning("again")
    captured = capsys.readouterr()
    payload = json.loads(captured.out.strip().splitlines()[-1])
    assert payload["event"] == "again"
    assert payload["level"] == "warning"
