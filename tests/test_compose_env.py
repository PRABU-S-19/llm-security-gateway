"""scripts/compose_env.py: per-service secrets for Docker Compose (Day 12)."""

import pytest

from dashboard.passwords import check_password
from scripts import compose_env


def read(path):
    return {k: v.strip("'") for k, _, v in (l.partition("=") for l in path.read_text().splitlines())}


@pytest.fixture
def deploy(tmp_path, monkeypatch):
    monkeypatch.setattr(compose_env, "DEPLOY", tmp_path)
    compose_env.main(force=False)
    return tmp_path


def test_each_service_gets_only_its_own_secrets(deploy):
    gw, demo, dash, pg = (read(deploy / f) for f in
                          ("gateway.env", "demo.env", "dashboard.env", "postgres.env"))
    assert demo["GATEWAY_API_KEYS"] == gw["GATEWAY_API_KEYS"]
    assert dash["GATEWAY_ADMIN_KEYS"] == gw["GATEWAY_ADMIN_KEYS"]
    assert set(demo) == {"GATEWAY_API_KEYS", "DEMO_ALLOW_BYPASS"}  # the browser-facing app
    assert "GATEWAY_API_KEYS" not in dash and "POSTGRES_PASSWORD" not in gw | dash
    assert pg["GATEWAY_DB_PASSWORD"] in gw["DATABASE_URL"]
    assert pg["DASHBOARD_DB_PASSWORD"] in dash["DASHBOARD_DATABASE_URL"]
    assert len({gw["GATEWAY_API_KEYS"], gw["GATEWAY_ADMIN_KEYS"], pg["POSTGRES_PASSWORD"],
                pg["GATEWAY_DB_PASSWORD"], pg["DASHBOARD_DB_PASSWORD"]}) == 5


def test_dashboard_password_matches_hash_and_is_quoted(deploy):
    password = (deploy / "dashboard-password.txt").read_text().split("password: ")[1].strip()
    line = next(l for l in (deploy / "dashboard.env").read_text().splitlines()
                if l.startswith("DASHBOARD_PASSWORD_HASH="))
    assert line.endswith("'") and "$" in line  # single quotes: Compose must not expand '$'
    assert check_password(password, read(deploy / "dashboard.env")["DASHBOARD_PASSWORD_HASH"])


def test_existing_secrets_are_kept_unless_forced(deploy):
    before = (deploy / "gateway.env").read_text()
    compose_env.main(force=False)
    assert (deploy / "gateway.env").read_text() == before
    compose_env.main(force=True)
    assert (deploy / "gateway.env").read_text() != before
