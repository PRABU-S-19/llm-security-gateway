"""Make the secrets for `docker compose up`: random keys and passwords, one file per service,
so each container gets only what it needs.

    python3 -m scripts.compose_env            # once, from the repo root
    python3 -m scripts.compose_env --force    # new secrets (then: docker compose down -v)
    python3 -m scripts.compose_env --public demo.example.com   # also the public demo's login

Standard library only. Files go to deploy/ and are git-ignored. The dashboard password is
written to deploy/dashboard-password.txt and never printed.
"""

import os
import secrets
import sys
from pathlib import Path

from dashboard.passwords import hash_password

DEPLOY = Path(__file__).parents[1] / "deploy"
FILES = ("postgres.env", "gateway.env", "demo.env", "dashboard.env", "dashboard-password.txt")


def token(n: int = 24) -> str:
    return secrets.token_urlsafe(n)


def write(name: str, values: dict[str, str]) -> None:
    # Single quotes: Docker Compose takes the value literally (the scrypt hash contains '$').
    text = "".join(f"{k}='{v}'\n" for k, v in values.items())
    path = DEPLOY / name
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def main(force: bool) -> None:
    existing = [f for f in FILES if (DEPLOY / f).exists()]
    if existing and not force:
        print(f"Keeping the existing secrets in deploy/ ({', '.join(existing)}).")
        return
    if existing:
        print("Making new secrets. The database still has the old ones: run "
              "`docker compose down -v` (this deletes the stack's data) before starting again.")
    api_key, admin_key = f"gw-{token()}", f"adm-{token()}"
    gw_pw, dash_pw, pg_pw, ui_pw = token(), token(), token(), token(15)
    write("postgres.env", {"POSTGRES_PASSWORD": pg_pw, "GATEWAY_DB_PASSWORD": gw_pw,
                           "DASHBOARD_DB_PASSWORD": dash_pw})
    write("gateway.env", {"GATEWAY_API_KEYS": api_key, "GATEWAY_ADMIN_KEYS": admin_key,
                          "DATABASE_URL": f"postgresql://gateway:{gw_pw}@postgres:5432/gateway",
                          "DOC_ALLOWED_DOMAINS": "acme.example"})
    write("demo.env", {"GATEWAY_API_KEYS": api_key, "DEMO_ALLOW_BYPASS": "true"})
    write("dashboard.env", {
        "DASHBOARD_DATABASE_URL": f"postgresql://lsg_dashboard:{dash_pw}@postgres:5432/gateway",
        "DASHBOARD_USER": "admin", "DASHBOARD_PASSWORD_HASH": hash_password(ui_pw),
        "DASHBOARD_SECRET": token(32), "GATEWAY_ADMIN_KEYS": admin_key})
    pw_file = DEPLOY / "dashboard-password.txt"
    pw_file.write_text(f"user: admin\npassword: {ui_pw}\n", encoding="utf-8")
    os.chmod(pw_file, 0o600)
    print("Secrets written to deploy/. Dashboard sign-in: deploy/dashboard-password.txt")


def public(host: str, force: bool) -> None:
    """Caddy's settings for public hosting: the site name and the password interviewers use."""
    if (DEPLOY / "caddy.env").exists() and not force:
        print("Keeping the existing deploy/caddy.env.")
        return
    if not host or host.startswith("-") or any(c in host for c in " {}\n"):
        raise SystemExit("Give the site's host name, e.g. --public demo.example.com")
    password = token(12)
    write("caddy.env", {"SITE_HOST": host, "DEMO_USER": "reviewer", "DEMO_PASSWORD": password})
    path = DEPLOY / "demo-password.txt"
    path.write_text(f"https://{host}\nuser: reviewer\npassword: {password}\n", encoding="utf-8")
    os.chmod(path, 0o600)
    print("Demo login written to deploy/demo-password.txt (share it with interviewers only).")


if __name__ == "__main__":
    args = sys.argv[1:]
    main(force="--force" in args)
    if "--public" in args:
        i = args.index("--public")
        public(args[i + 1] if i + 1 < len(args) else "", force="--force" in args)
