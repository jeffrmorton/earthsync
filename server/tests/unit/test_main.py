"""Tests for the uvicorn entry-point module."""

import runpy
from unittest import mock


def test_main_module_exposes_app():
    import earthsync_server.main as main_module

    assert main_module.app is not None


def test_main_guard_runs_uvicorn():
    """Executing the module as __main__ starts uvicorn with the configured port."""
    with mock.patch("uvicorn.run") as run:
        runpy.run_module("earthsync_server.main", run_name="__main__")
    run.assert_called_once()
    _args, kwargs = run.call_args
    assert kwargs["port"] is not None
    assert kwargs["host"] == "0.0.0.0"  # noqa: S104
