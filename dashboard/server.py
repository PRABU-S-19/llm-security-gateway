"""Admin dashboard (Day 10): overview, live events, users. A separate app from the gateway.

    uv run uvicorn dashboard.server:app --port 8070

Security model:
- Login with a username and password; only a scrypt hash is stored (DASHBOARD_PASSWORD_HASH in
  .env.db; set it with `python -m dashboard.set_password`). Five failed logins per address in
  15 minutes lock that address out for the rest of the window.
- The session is a signed, expiring cookie (HMAC-SHA256, HttpOnly, SameSite=Strict).
  Every state-changing call also needs the X-Requested-With header, which a cross-site form
  cannot send.
- Reads Postgres as lsg_dashboard (SELECT only on the audit tables), reads risk scores from Redis,
  and makes changes only through the gateway's admin API, with the admin key kept here on the
  server. The browser never sees a key.
"""

import base64
import hashlib
import hmac
import json
import os
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path

import asyncpg
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from redis.asyncio import Redis

from gateway.risk import RiskEngine

HERE = Path(__file__).parent
COOKIE = "lsg_dash"
SESSION_S = 8 * 3600
FAIL_WINDOW_S, FAIL_MAX = 900, 5


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", ".env.db"), extra="ignore")
    dashboard_database_url: str = ""
    dashboard_user: str = "admin"
    dashboard_password_hash: str = ""
    dashboard_secret: str = ""
    dashboard_secure_cookie: bool = False  # set true behind HTTPS
    redis_url: str = "redis://127.0.0.1:6379/0"
    gateway_url: str = "http://127.0.0.1:8080"
    gateway_admin_keys: str = ""
    risk_half_life_hours: float = 24


settings = Settings()


# ---------- passwords and sessions ----------
def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        _, salt, _ = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt)), stored)


def _sign(payload: str) -> str:
    return hmac.new(settings.dashboard_secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_session(user: str) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"u": user, "exp": int(time.time()) + SESSION_S}).encode())
    return f"{payload.decode()}.{_sign(payload.decode())}"


def read_session(token: str | None) -> str | None:
    if not token or "." not in token or not settings.dashboard_secret:
        return None
    payload, sig = token.rsplit(".", 1)
    if not hmac.compare_digest(_sign(payload), sig):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(payload))
    except ValueError:
        return None
    return data["u"] if data.get("exp", 0) > time.time() else None


_failures: dict[str, list[float]] = defaultdict(list)


def _locked(ip: str) -> bool:
    now = time.time()
    _failures[ip] = [t for t in _failures[ip] if now - t < FAIL_WINDOW_S]
    return len(_failures[ip]) >= FAIL_MAX


# ---------- app ----------
@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.pool, app.state.db_tried = None, 0.0
    await _connect(app)
    app.state.redis = Redis.from_url(settings.redis_url, socket_timeout=0.5, socket_connect_timeout=0.5)
    app.state.risk = RiskEngine(app.state.redis, settings.risk_half_life_hours)
    app.state.http = httpx.AsyncClient(base_url=settings.gateway_url, timeout=5)
    yield
    if app.state.pool:
        await app.state.pool.close()
    await app.state.redis.aclose()
    await app.state.http.aclose()


app = FastAPI(title="LLM Security Gateway: admin dashboard", lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


@app.middleware("http")
async def headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    return response


def current_user(request: Request) -> str:
    user = read_session(request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "Sign in first.")
    return user


def same_origin(request: Request) -> None:
    if request.headers.get("x-requested-with") != "dashboard":
        raise HTTPException(403, "Missing request header.")


async def _connect(app: FastAPI) -> None:
    """Connect to the audit database; retried at most every 10 s, so the dashboard picks it up
    without a restart once scripts/db_setup.sh has run."""
    if app.state.pool or not settings.dashboard_database_url or time.time() - app.state.db_tried < 10:
        return
    app.state.db_tried = time.time()
    try:
        app.state.pool = await asyncpg.create_pool(settings.dashboard_database_url, min_size=1,
                                                   max_size=4, timeout=5)
    except (OSError, asyncpg.PostgresError) as e:
        app.state.db_error = type(e).__name__  # never echo the message: it can contain the address


async def db(request: Request) -> asyncpg.Pool:
    await _connect(request.app)
    if not request.app.state.pool:
        raise HTTPException(503, "The audit database is not connected. Run scripts/db_setup.sh "
                                 "and restart the dashboard.")
    return request.app.state.pool


@app.get("/")
async def index():
    return FileResponse(HERE / "static" / "index.html")


class Login(BaseModel):
    user: str = Field(max_length=64)
    password: str = Field(max_length=256)


@app.post("/api/login")
async def login(body: Login, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    if _locked(ip):
        raise HTTPException(429, "Too many failed sign-ins. Wait 15 minutes.")
    ok = (settings.dashboard_password_hash and settings.dashboard_secret
          and hmac.compare_digest(body.user, settings.dashboard_user)
          and check_password(body.password, settings.dashboard_password_hash))
    if not ok:
        _failures[ip].append(time.time())
        raise HTTPException(401, "Wrong username or password.")
    _failures.pop(ip, None)
    response.set_cookie(COOKIE, make_session(body.user), max_age=SESSION_S, httponly=True,
                        samesite="strict", secure=settings.dashboard_secure_cookie, path="/")
    return {"user": body.user}


@app.post("/api/logout", dependencies=[Depends(same_origin)])
async def logout(response: Response):
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@app.get("/api/me")
async def me(user: str = Depends(current_user)):
    return {"user": user}


@app.get("/api/overview")
async def overview(request: Request, user: str = Depends(current_user)):
    pool = await db(request)
    async with pool.acquire() as con:
        k = await con.fetchrow("""
            SELECT count(*) AS requests,
                   count(*) FILTER (WHERE decision = 'block') AS blocked,
                   count(*) FILTER (WHERE decision = 'flag') AS flagged,
                   count(*) FILTER (WHERE decision IN ('refused', 'error')) AS refused,
                   coalesce(sum((SELECT sum(value::int) FROM jsonb_each_text(masked))), 0) AS redactions,
                   percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms)
                       FILTER (WHERE decision IN ('allow', 'flag', 'block')) AS p95
            FROM audit.events WHERE ts > now() - interval '24 hours'""")
        hours = await con.fetch("""
            SELECT h AS hour, count(e.id) AS requests, count(e.id) FILTER (WHERE e.decision = 'block') AS blocked
            FROM generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()),
                                 interval '1 hour') h
            LEFT JOIN audit.events e ON date_trunc('hour', e.ts) = h
            GROUP BY h ORDER BY h""")
        owasp = await con.fetch("""
            SELECT o AS category, count(*) AS n FROM audit.events, unnest(owasp) o
            WHERE ts > now() - interval '24 hours' GROUP BY o ORDER BY n DESC""")
    users = await _risk_users(request)
    return {"kpis": {**dict(k), "p95": round(k["p95"]) if k["p95"] is not None else None},
            "hours": [{"hour": r["hour"].isoformat(), "requests": r["requests"], "blocked": r["blocked"]}
                      for r in hours],
            "owasp": [dict(r) for r in owasp], "risky": users[:5]}


EVENT_COLS = "id, ts, user_id, role, status, decision, blocked_at, latency_ms, codes, classifier_score"


@app.get("/api/events")
async def events(request: Request, since: str | None = None, decision: str | None = None,
                 user_id: str | None = None, limit: int = 100, user: str = Depends(current_user)):
    limit = max(1, min(limit, 500))
    where, args = [], []
    if since:
        args.append(_ts(since))
        where.append(f"ts > ${len(args)}")
    if decision in ("allow", "flag", "block", "refused", "error"):
        args.append(decision)
        where.append(f"decision = ${len(args)}")
    if user_id:
        args.append(user_id[:128])
        where.append(f"user_id = ${len(args)}")
    sql = (f"SELECT {EVENT_COLS} FROM audit.events {'WHERE ' + ' AND '.join(where) if where else ''} "
           f"ORDER BY ts DESC LIMIT {limit}")
    async with (await db(request)).acquire() as con:
        rows = await con.fetch(sql, *args)
    return [_jsonable(r) for r in rows]


@app.get("/api/events/{event_id}")
async def event(event_id: str, request: Request, user: str = Depends(current_user)):
    try:
        import uuid
        eid = uuid.UUID(event_id)
    except ValueError:
        raise HTTPException(404, "No such event.")
    async with (await db(request)).acquire() as con:
        row = await con.fetchrow("SELECT * FROM audit.events WHERE id = $1", eid)
    if not row:
        raise HTTPException(404, "No such event.")
    return _jsonable(row)


@app.get("/api/users")
async def users(request: Request, user: str = Depends(current_user)):
    risky = await _risk_users(request)
    last: dict = {}
    await _connect(request.app)
    if request.app.state.pool:
        async with request.app.state.pool.acquire() as con:
            rows = await con.fetch("""
                SELECT user_id, max(ts) AS last, count(*) AS events,
                       count(*) FILTER (WHERE decision = 'block') AS blocked
                FROM audit.events WHERE user_id IS NOT NULL AND ts > now() - interval '7 days'
                GROUP BY user_id ORDER BY last DESC LIMIT 500""")
        last = {r["user_id"]: r for r in rows}
    seen = {u["user"] for u in risky}
    out = [{**u, **_activity(last.get(u["user"]))} for u in risky]
    out += [{"user": uid, "score": 0.0, "level": 0, "level_name": "Normal", "blocked_for_s": 0,
             **_activity(r)} for uid, r in last.items() if uid not in seen]
    return out


def _admin_key() -> str:
    key = next((k.strip() for k in settings.gateway_admin_keys.split(",") if len(k.strip()) >= 16), None)
    if not key:
        raise HTTPException(503, "No gateway admin key is configured for the dashboard.")
    return key


@app.get("/api/policy")
async def policy(request: Request, user: str = Depends(current_user)):
    """The policy the running gateway uses (read-only: policy changes go through config + review)."""
    try:
        r = await request.app.state.http.get("/admin/policy", headers={"Authorization": f"Bearer {_admin_key()}"})
    except httpx.HTTPError:
        raise HTTPException(502, "The gateway is not reachable.")
    if r.status_code != 200:
        raise HTTPException(502, f"The gateway refused to show its policy ({r.status_code}).")
    return r.json()


@app.get("/api/policy/history")
async def policy_history(request: Request, user: str = Depends(current_user)):
    """Each policy version seen in the audit log, with when it was first and last used."""
    async with (await db(request)).acquire() as con:
        try:
            rows = await con.fetch("""
                SELECT policy_id, policy_version, min(ts) AS first, max(ts) AS last, count(*) AS events,
                       count(*) FILTER (WHERE decision = 'block') AS blocked
                FROM audit.events WHERE policy_version IS NOT NULL
                GROUP BY policy_id, policy_version ORDER BY min(ts) DESC LIMIT 50""")
        except asyncpg.UndefinedColumnError:
            raise HTTPException(503, "The audit table has no policy columns yet. Run scripts/db_setup.sh.")
    return [_jsonable(r) for r in rows]


SCORECARD = HERE.parent / "eval" / "results" / "scorecard.json"  # fixed path: no user input reaches it


@app.get("/api/redteam")
async def redteam(user: str = Depends(current_user)):
    if not SCORECARD.exists():
        raise HTTPException(404, "No results yet. Run: python -m eval.scorecard")
    return json.loads(SCORECARD.read_text(encoding="utf-8"))


@app.post("/api/users/{user_id}/reset", dependencies=[Depends(same_origin)])
async def reset_user(user_id: str, request: Request, user: str = Depends(current_user)):
    key = _admin_key()
    try:
        r = await request.app.state.http.delete(f"/admin/risk/{user_id[:128]}", headers={
            "Authorization": f"Bearer {key}", "X-Admin-Actor": f"dashboard:{user}"})
    except httpx.HTTPError:
        raise HTTPException(502, "The gateway is not reachable.")
    if r.status_code != 200:
        raise HTTPException(502, f"The gateway refused the reset ({r.status_code}).")
    return {"user": user_id, "reset": True}


@app.get("/api/health")
async def health(request: Request, user: str = Depends(current_user)):
    status = {"database": "connected" if request.app.state.pool else
              f"not connected: {getattr(request.app.state, 'db_error', 'DASHBOARD_DATABASE_URL not set')}"}
    try:
        await request.app.state.redis.ping()
        status["redis"] = "up"
    except OSError:
        status["redis"] = "down"
    except Exception as e:  # noqa: BLE001 - shown to the admin as-is
        status["redis"] = f"down: {type(e).__name__}"
    try:
        r = await request.app.state.http.get("/health")
        status["gateway"] = r.json()
    except (httpx.HTTPError, ValueError):
        status["gateway"] = "down"
    return status


# ---------- helpers ----------
async def _risk_users(request: Request) -> list[dict]:
    engine: RiskEngine = request.app.state.risk
    out = []
    try:
        async for key in request.app.state.redis.scan_iter(match=engine.prefix + "*", count=500):
            uid = (key.decode() if isinstance(key, bytes) else key)[len(engine.prefix):]
            out.append(await engine.peek(uid))
            if len(out) >= 1000:
                break
    except OSError:
        return []
    except Exception:  # noqa: BLE001 - Redis down: the page still works without scores
        return []
    return sorted(out, key=lambda u: (-u["level"], -u["score"]))


def _activity(r) -> dict:
    if not r:
        return {"last": None, "events": 0, "blocked": 0}
    return {"last": r["last"].isoformat(), "events": r["events"], "blocked": r["blocked"]}


def _ts(value: str):
    from datetime import datetime
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise HTTPException(400, "Bad 'since' time.")


def _jsonable(row) -> dict:
    out = {}
    for k, v in dict(row).items():
        if hasattr(v, "isoformat"):
            v = v.isoformat()
        elif k in ("findings", "risk", "documents", "masked") and isinstance(v, str):
            v = json.loads(v)
        elif not isinstance(v, (str, int, float, bool, list, dict, type(None))):
            v = str(v)
        out[k] = v
    return out


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
