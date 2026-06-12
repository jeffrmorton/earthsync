"""Tests for authentication endpoints."""

import pytest


@pytest.mark.asyncio
async def test_register_success(client):
    resp = await client.post(
        "/api/auth/register",
        json={"username": "testuser", "password": "securepass123"},
    )
    assert resp.status_code == 201
    assert resp.json()["username"] == "testuser"


@pytest.mark.asyncio
async def test_register_duplicate(client):
    await client.post(
        "/api/auth/register",
        json={"username": "testuser", "password": "securepass123"},
    )
    resp = await client.post(
        "/api/auth/register",
        json={"username": "testuser", "password": "securepass123"},
    )
    assert resp.status_code == 409
    assert "already taken" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_register_invalid_username_too_short(client):
    resp = await client.post(
        "/api/auth/register",
        json={"username": "ab", "password": "securepass123"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_register_invalid_password_too_short(client):
    resp = await client.post(
        "/api/auth/register",
        json={"username": "testuser", "password": "short"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_register_invalid_username_pattern(client):
    resp = await client.post(
        "/api/auth/register",
        json={"username": "bad user!", "password": "securepass123"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_login_success(client):
    await client.post(
        "/api/auth/register",
        json={"username": "testuser", "password": "securepass123"},
    )
    resp = await client.post(
        "/api/auth/login",
        json={"username": "testuser", "password": "securepass123"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "token" in data
    assert data["expires_in"] == 3600


@pytest.mark.asyncio
async def test_login_wrong_password(client):
    await client.post(
        "/api/auth/register",
        json={"username": "testuser", "password": "securepass123"},
    )
    resp = await client.post(
        "/api/auth/login",
        json={"username": "testuser", "password": "wrongpassword"},
    )
    assert resp.status_code == 401
    assert "Invalid credentials" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_login_missing_user(client):
    resp = await client.post(
        "/api/auth/login",
        json={"username": "nobody", "password": "securepass123"},
    )
    assert resp.status_code == 401
    assert "Invalid credentials" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_login_unknown_user_still_verifies_dummy_hash(client, monkeypatch):
    """Unknown usernames trigger a dummy Argon2 verify to avoid timing enumeration."""
    import earthsync_server.routes.auth as auth_module

    calls = {"n": 0}
    real_verify = auth_module.ph.verify

    def counting_verify(password, hashed):
        calls["n"] += 1
        return real_verify(password, hashed)

    monkeypatch.setattr(auth_module.ph, "verify", counting_verify)
    resp = await client.post(
        "/api/auth/login",
        json={"username": "ghost", "password": "securepass123"},
    )
    assert resp.status_code == 401
    # The dummy verify must have run for the unknown user.
    assert calls["n"] == 1
