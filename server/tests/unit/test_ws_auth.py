"""Tests for WebSocket endpoint authentication."""

from datetime import UTC, datetime, timedelta

import pytest
from jwt import encode
from starlette.testclient import TestClient


def test_ws_anonymous_allowed(app):
    """Anonymous WebSocket connections (no token) should be accepted."""
    client = TestClient(app)
    with client.websocket_connect("/ws/data") as ws:
        assert ws is not None


def test_ws_with_valid_token_accepted(app):
    """WebSocket connections with a valid JWT token should be accepted."""
    payload = {
        "sub": "testuser",
        "iat": datetime.now(UTC),
        "exp": datetime.now(UTC) + timedelta(hours=1),
    }
    token = encode(payload, "test-jwt-secret-key", algorithm="HS256")
    client = TestClient(app)
    with client.websocket_connect(f"/ws/data?token={token}") as ws:
        assert ws is not None


def test_ws_with_invalid_token_rejected(app):
    """WebSocket connections with an invalid JWT token should be rejected with 4001."""
    client = TestClient(app)
    with pytest.raises(Exception) as exc_info:  # noqa: PT011
        with client.websocket_connect("/ws/data?token=invalid-token"):
            pass
    # Starlette raises on non-accept close
    assert exc_info.value is not None


def test_ws_with_expired_token_rejected(app):
    """WebSocket connections with an expired JWT token should be rejected."""
    payload = {
        "sub": "testuser",
        "iat": datetime.now(UTC) - timedelta(hours=2),
        "exp": datetime.now(UTC) - timedelta(hours=1),
    }
    token = encode(payload, "test-jwt-secret-key", algorithm="HS256")
    client = TestClient(app)
    with pytest.raises(Exception) as exc_info:  # noqa: PT011
        with client.websocket_connect(f"/ws/data?token={token}"):
            pass
    assert exc_info.value is not None


def _valid_token() -> str:
    payload = {
        "sub": "testuser",
        "iat": datetime.now(UTC),
        "exp": datetime.now(UTC) + timedelta(hours=1),
    }
    return encode(payload, "test-jwt-secret-key", algorithm="HS256")


def test_ws_token_via_subprotocol_accepted(app):
    """A JWT supplied via the Sec-WebSocket-Protocol header authenticates.

    The standard pattern: send subprotocols ['authorization', '<JWT>']; the
    server validates and echoes back the 'authorization' subprotocol.
    """
    client = TestClient(app)
    with client.websocket_connect("/ws/data", subprotocols=["authorization", _valid_token()]) as ws:
        assert ws is not None
        # Server selects the 'authorization' subprotocol it understands.
        assert ws.accepted_subprotocol == "authorization"


def test_ws_invalid_token_via_subprotocol_rejected(app):
    """An invalid JWT via subprotocol is rejected (close, no accept)."""
    client = TestClient(app)
    with pytest.raises(Exception):  # noqa: B017, PT011
        with client.websocket_connect("/ws/data", subprotocols=["authorization", "not-a-jwt"]):
            pass


def test_ws_subprotocol_without_authorization_is_anonymous(app):
    """Subprotocols that don't include 'authorization' fall through to anonymous."""
    client = TestClient(app)
    with client.websocket_connect("/ws/data", subprotocols=["chat"]) as ws:
        assert ws is not None


def test_ws_query_token_still_works_as_fallback(app):
    """The deprecated ?token= query param continues to authenticate."""
    client = TestClient(app)
    with client.websocket_connect(f"/ws/data?token={_valid_token()}") as ws:
        assert ws is not None


def test_ws_token_from_subprotocols_helper():
    """The subprotocol token extractor handles all marker positions."""
    from earthsync_server.app import _ws_token_from_subprotocols

    assert _ws_token_from_subprotocols(["authorization", "jwt-123"]) == "jwt-123"
    assert _ws_token_from_subprotocols(["chat"]) is None
    assert _ws_token_from_subprotocols([]) is None
    # Marker present but no token following it.
    assert _ws_token_from_subprotocols(["authorization"]) is None


def test_ws_subprotocol_marker_without_token_is_anonymous(app):
    """'authorization' with no following token falls through to anonymous."""
    client = TestClient(app)
    with client.websocket_connect("/ws/data", subprotocols=["authorization"]) as ws:
        assert ws is not None
