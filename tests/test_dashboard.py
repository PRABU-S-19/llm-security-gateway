"""Day 10 dashboard: sign-in, sessions and request checks (no database needed)."""

import time

import pytest
from fastapi.testclient import TestClient

from dashboard import server


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server.settings, "dashboard_user", "admin")
    monkeypatch.setattr(server.settings, "dashboard_password_hash", server.hash_password("correct horse"))
    monkeypatch.setattr(server.settings, "dashboard_secret", "s" * 40)
    monkeypatch.setattr(server.settings, "dashboard_database_url", "")
    monkeypatch.setattr(server.settings, "redis_url", "redis://127.0.0.1:1/0")  # nothing listens there
    server._failures.clear()
    with TestClient(server.app) as c:
        yield c


def login(c, password="correct horse"):
    return c.post("/api/login", json={"user": "admin", "password": password})


def test_pages_need_sign_in(client):
    for path in ("/api/me", "/api/overview", "/api/events", "/api/users", "/api/policy",
                 "/api/policy/history", "/api/redteam"):
        assert client.get(path).status_code == 401


def test_sign_in_sets_a_protected_cookie(client):
    r = login(client)
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert client.get("/api/me").json() == {"user": "admin"}


def test_wrong_password_then_lockout(client):
    for _ in range(server.FAIL_MAX):
        assert login(client, "nope").status_code == 401
    assert login(client).status_code == 429  # even the right password waits out the lockout


def test_forged_or_expired_session_is_rejected(client):
    good = server.make_session("admin")
    payload, sig = good.rsplit(".", 1)
    assert server.read_session(f"{payload}.{'0' * len(sig)}") is None
    import base64
    import json
    old = base64.urlsafe_b64encode(json.dumps({"u": "admin", "exp": int(time.time()) - 1}).encode()).decode()
    assert server.read_session(f"{old}.{server._sign(old)}") is None


def test_changes_need_the_dashboard_header(client):
    login(client)
    assert client.post("/api/users/u1/reset").status_code == 403  # a cross-site form cannot add the header


def test_security_headers(client):
    h = client.get("/").headers
    assert "frame-ancestors 'none'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"


def test_without_database_the_overview_says_what_to_do(client):
    login(client)
    r = client.get("/api/overview")
    assert r.status_code == 503 and "db_setup.sh" in r.json()["error"]
