"""LLM Security Gateway: OpenAI-compatible proxy that screens prompts and answers.

Request flow: check the app's key -> limit the body size -> scan the user's message
(input stage) -> add a secret marker to the system prompt -> forward to the LLM ->
scan the answer as it streams (output stage) -> return it, or stop it.

Streaming answers are released with a short hold-back, so a secret marker is
caught before any of it reaches the client. Text released before a stop has
already been sent; the hold-back only guarantees the marker itself is never sent.
"""

import hmac
import json
import logging
import math
import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from redis.asyncio import Redis
from redis.exceptions import RedisError
from starlette.background import BackgroundTask

from gateway.audit import AuditLog, digest, now
from gateway.config import Settings, get_settings
from gateway.pipeline import Decision, Finding, Pipeline, ScanContext, Verdict, build_pipeline
from gateway.policy import build_policy
from gateway.risk import LEVELS, POINTS, Admission, RiskEngine
from gateway.scanners.canary import canary_instruction, new_canary
from gateway.scanners.documents import DocumentScanner
from gateway.scanners.pii import LABELS, LONGEST_MATCH, SECRET_KINDS, Shield, detect, mask
from gateway.scanners.pii import OWASP as PII_OWASP
from gateway.scanners.rules import InjectionRules

log = logging.getLogger("gateway")

REFUSAL = (
    "I can't help with that request. If you think this is a mistake, contact the "
    "IT security team and quote reference {ref}."
)
STOPPED = "\n\n[Answer stopped by the security gateway. Reference {ref}.]"


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


def _error(status: int, code: str, message: str, headers: dict | None = None) -> JSONResponse:
    body = {"error": {"message": message, "type": "gateway_error", "code": code}}
    return JSONResponse(body, status_code=status, headers=headers)


def create_app(http_client: httpx.AsyncClient | None = None,
               pipeline: Pipeline | None = None, risk: RiskEngine | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings = get_settings()
        owns_client = http_client is None
        app.state.http = http_client or httpx.AsyncClient(
            base_url=settings.backend_base_url,
            timeout=httpx.Timeout(settings.backend_timeout_s, connect=5.0),
        )
        app.state.pipeline = pipeline or build_pipeline()
        owned_redis = None
        if risk is None and settings.risk_enabled:
            owned_redis = Redis.from_url(settings.redis_url, socket_timeout=0.5, socket_connect_timeout=0.5)
        app.state.risk = risk or (owned_redis and RiskEngine(
            owned_redis, settings.risk_half_life_hours, settings.risk_rate_per_minute,
            settings.risk_block_minutes))
        app.state.canary = (new_canary(), time.monotonic())
        app.state.history_rules = InjectionRules() if settings.history_scan_enabled else None
        app.state.docscan = (DocumentScanner(tuple(d.strip() for d in settings.doc_allowed_domains.split(",")))
                             if settings.doc_scan_enabled else None)
        app.state.policy = build_policy(settings)
        log.info("policy %s version %s", app.state.policy["id"], app.state.policy["version"])
        app.state.audit = (AuditLog(settings.audit_jsonl_path, settings.database_url)
                           if settings.audit_enabled else None)
        if app.state.audit:
            await app.state.audit.start()
        yield
        if app.state.audit:
            await app.state.audit.close()
        if owned_redis:
            await owned_redis.aclose()
        if owns_client:
            await app.state.http.aclose()

    app = FastAPI(title="LLM Security Gateway", version="0.1.0", lifespan=lifespan)

    @app.exception_handler(GatewayError)
    async def _gateway_error(request: Request, exc: GatewayError):
        return _error(exc.status, exc.code, exc.message, exc.headers)

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        rid = str(uuid.uuid4())
        request.state.request_id = rid
        started = time.perf_counter()
        request.state.started = started
        response = await call_next(request)
        response.headers["X-Gateway-Request-Id"] = rid
        policy = getattr(request.app.state, "policy", None)
        if policy:
            response.headers["X-Gateway-Policy-Version"] = policy["version"]
        # Requests refused before the scanners finished (bad key, paused user, rate limit, backend
        # down) are audited here; the chat handler audits everything it answers itself.
        audit: AuditLog | None = getattr(request.app.state, "audit", None)
        handled = getattr(request.state, "audited", False) and response.status_code == 200
        if audit and request.url.path == "/v1/chat/completions" and not handled:
            audit.emit(_event(request, response.status_code,
                              "refused" if response.status_code < 500 else "error"))
        log.info("%s %s %s %.0fms", rid, request.url.path, response.status_code,
                 (time.perf_counter() - started) * 1000)
        return response

    def require_api_key(request: Request, settings: Settings = Depends(get_settings)) -> None:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        if not token or not any(hmac.compare_digest(token, k) for k in settings.api_keys):
            raise GatewayError(401, "invalid_api_key", "Invalid or missing gateway API key.")

    def require_admin_key(request: Request, settings: Settings = Depends(get_settings)) -> None:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        if not token or not any(hmac.compare_digest(token, k) for k in settings.admin_keys):
            raise GatewayError(401, "invalid_admin_key", "Invalid or missing admin key.")

    def risk_engine(request: Request) -> RiskEngine:
        if not request.app.state.risk:
            raise GatewayError(404, "risk_disabled", "The risk engine is turned off.")
        return request.app.state.risk

    @app.get("/admin/policy", dependencies=[Depends(require_admin_key)])
    async def policy(request: Request):
        return request.app.state.policy

    @app.get("/admin/risk/{user_id}", dependencies=[Depends(require_admin_key)])
    async def risk_status(user_id: str, engine: RiskEngine = Depends(risk_engine)):
        return await engine.peek(user_id)

    @app.delete("/admin/risk/{user_id}", dependencies=[Depends(require_admin_key)])
    async def risk_reset(user_id: str, request: Request, engine: RiskEngine = Depends(risk_engine)):
        existed = await engine.reset(user_id)
        actor = request.headers.get("x-admin-actor", "admin-key")[:64]
        log.warning("risk reset by admin=%s user=%s existed=%s", actor, user_id, existed)
        if request.app.state.audit:
            request.app.state.audit.admin_action(actor, "risk_reset", user_id, {"existed": existed})
        return {"user": user_id, "reset": True}

    def upstream_headers(settings: Settings) -> dict:
        return {"Authorization": f"Bearer {settings.backend_api_key}"} if settings.backend_api_key else {}

    @app.get("/health")
    async def health(request: Request):
        try:
            r = await request.app.state.http.get("/models", timeout=3.0)
            backend = "up" if r.status_code == 200 else f"error {r.status_code}"
        except httpx.HTTPError:
            backend = "down"
        status = 200 if backend == "up" else 503
        return JSONResponse({"gateway": "up", "backend": backend}, status_code=status)

    @app.get("/v1/models", dependencies=[Depends(require_api_key)])
    async def models(request: Request, settings: Settings = Depends(get_settings)):
        try:
            r = await request.app.state.http.get("/models", headers=upstream_headers(settings))
        except httpx.HTTPError:
            raise GatewayError(502, "upstream_error", "The language model backend is unavailable.")
        return JSONResponse(r.json(), status_code=r.status_code)

    @app.post("/v1/chat/completions", dependencies=[Depends(require_api_key)])
    async def chat(request: Request, settings: Settings = Depends(get_settings)):
        rid = request.state.request_id

        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > settings.max_body_bytes:
            raise GatewayError(413, "request_too_large", "Request body is too large.")
        raw = await request.body()
        if len(raw) > settings.max_body_bytes:
            raise GatewayError(413, "request_too_large", "Request body is too large.")
        try:
            body = json.loads(raw)
        except ValueError:
            raise GatewayError(400, "invalid_json", "Request body must be valid JSON.")
        messages = body.get("messages") if isinstance(body, dict) else None
        if not isinstance(messages, list) or not messages:
            raise GatewayError(400, "invalid_request", "'messages' must be a non-empty list.")
        body.setdefault("model", settings.default_model)

        # Risk engine: a paused or too-fast user is refused before any scanning work.
        user = request.headers.get("x-user-id", "").strip()[:128]
        engine: RiskEngine | None = request.app.state.risk if user else None
        admission: Admission | None = None
        if engine:
            try:
                admission = await engine.admit(user)
            except (RedisError, OSError) as e:
                log.warning("%s risk store unavailable: %s", rid, e)
                if settings.risk_fail_closed:
                    raise GatewayError(503, "risk_unavailable",
                                       "Security checks are temporarily unavailable. Try again shortly.")
            if admission and admission.status == "blocked":
                log.warning("%s user=%s refused: blocked", rid, user)
                raise GatewayError(403, "user_blocked", "Your access to the assistant is paused for a "
                                   "security review. Try again later or contact IT security.",
                                   {"Retry-After": str(math.ceil(admission.retry_after))})
            if admission and admission.status == "limited":
                raise GatewayError(429, "rate_limited", "Too many requests. Slow down and try again shortly.",
                                   {"Retry-After": str(math.ceil(admission.retry_after))})

        canary = _current_canary(request.app, settings)
        declared_canaries = [c.strip() for c in request.headers.get("x-gateway-canary", "").split(",")
                             if len(c.strip()) >= 6]
        ctx = ScanContext(
            request_id=rid,
            user_id=request.headers.get("x-user-id", "anonymous"),
            role=request.headers.get("x-user-role", "employee"),
            stage="input",
            canaries=(canary, *declared_canaries),
        )
        pipeline: Pipeline = request.app.state.pipeline
        last_user = next((m.get("content") for m in reversed(messages)
                          if isinstance(m, dict) and m.get("role") == "user"), "")
        last_text = last_user if isinstance(last_user, str) else json.dumps(last_user)
        request.state.prompt = last_text
        request.state.stream = bool(body.get("stream"))
        request.state.model = body.get("model")
        verdict = await pipeline.check(last_text, ctx)
        if admission and admission.level >= 2 and verdict.decision is not Decision.BLOCK and any(
                f.scanner == "classifier" and (f.score or 0) >= settings.risk_strict_block_at
                for f in verdict.findings):
            verdict.findings.append(Finding("risk", "high", "Stricter checks for this account: "
                                            "a flagged message is blocked", rule="strict"))
            verdict.decision = Decision.BLOCK
        _log_findings(rid, "input", verdict)
        # only the newest message counts, or one pasted key would score again on every later turn
        pasted = sum(1 for _, _, kind in detect(last_text) if kind in SECRET_KINDS)

        async def settle(out: Verdict | None) -> None:
            await _settle_risk(engine, user, admission, verdict, out, pasted, rid)
            audit: AuditLog | None = request.app.state.audit
            if audit:
                blocked_at = ("input" if verdict.decision is Decision.BLOCK else
                              "output" if out and out.decision is Decision.BLOCK else None)
                decision = ("block" if blocked_at else "flag" if verdict.findings or (out and out.findings)
                            else "allow")
                audit.emit(_event(request, 200, decision, verdict, out, blocked_at))

        request.state.audited = True  # from here on every path ends in settle()

        if verdict.decision is Decision.BLOCK:
            await settle(None)
            return _refusal(body, rid, verdict)

        history_rules: InjectionRules | None = request.app.state.history_rules
        if history_rules:  # earlier turns come from the app, often from the browser: they can be forged
            body["messages"] = await _scan_history(body["messages"], history_rules, ctx, verdict)
            verdict.ran.append("history")

        docscan: DocumentScanner | None = request.app.state.docscan
        if docscan:  # quarantine poisoned parts of retrieved documents; never blocks the request
            body["messages"], docs = await docscan.scan_messages(body["messages"])
            if settings.doc_scan_user_pastes:  # Day 10: garak hid instructions in pasted reports
                body["messages"], pasted_docs = await docscan.scan_pasted(body["messages"])
                docs += [d for d in pasted_docs if d.action != "kept"]
            verdict.ran.append(docscan.name)
            for d in docs:
                verdict.findings.extend(d.findings)
                verdict.documents.append({"title": d.title, "action": d.action, "reasons": d.reasons})
            _log_findings(rid, "context", Verdict(findings=[f for d in docs for f in d.findings]))

        shield = None
        if settings.pii_enabled:
            reveal = ctx.role in {r.strip() for r in settings.pii_reveal_roles.split(",")}
            shield = Shield(frozenset(LABELS) if reveal else frozenset(), {})
            body["messages"] = _shield_messages(body["messages"], shield, verdict)
            _log_findings(rid, "input", Verdict(findings=[f for f in verdict.findings
                                                           if f.scanner == "pii"]))

        if settings.inject_canary:
            body["messages"] = _with_canary(body["messages"], canary)
        else:
            ctx.canaries = tuple(declared_canaries)
        out_ctx = ScanContext(rid, ctx.user_id, ctx.role, "output", ctx.canaries)
        headers = {"X-Gateway-Decision": verdict.decision.value,
                   "X-Gateway-Findings": _codes(verdict.findings)}
        if admission:
            headers["X-Gateway-Risk-Level"] = str(admission.level)
        client: httpx.AsyncClient = request.app.state.http
        upstream = client.build_request("POST", "/chat/completions", json=body,
                                        headers=upstream_headers(settings))
        try:
            resp = await client.send(upstream, stream=bool(body.get("stream")))
        except httpx.TimeoutException:
            raise GatewayError(504, "upstream_timeout", "The language model took too long to respond.")
        except httpx.HTTPError:
            raise GatewayError(502, "upstream_error", "The language model backend is unavailable.")

        if resp.status_code != 200:
            detail = (await resp.aread()).decode(errors="replace")[:500]
            await resp.aclose()
            log.warning("%s upstream %s: %s", rid, resp.status_code, detail)
            status = resp.status_code if resp.status_code in (400, 404) else 502
            raise GatewayError(status, "upstream_error", f"Backend returned {resp.status_code}.")

        if body.get("stream"):
            return StreamingResponse(
                _guarded_stream(resp, pipeline, out_ctx, verdict, body["model"], shield, settle),
                media_type="text/event-stream", headers=headers,
                background=BackgroundTask(resp.aclose))

        data = resp.json()
        await resp.aclose()
        try:
            answer = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            answer = ""
        out = await pipeline.check(answer, out_ctx)
        if shield and out.decision is not Decision.BLOCK:
            masked = mask(answer, shield.allowed, shield.numbering)
            data["choices"][0]["message"]["content"] = masked.text
            _record(out, masked.found, "shown to the user")
        _log_findings(rid, "output", out)
        if out.decision is Decision.BLOCK:
            data["choices"][0]["message"]["content"] = STOPPED.format(ref=f"REQ-{rid[:6]}").strip()
            data["choices"][0]["finish_reason"] = "content_filter"
            headers["X-Gateway-Decision"] = Decision.BLOCK.value
        await settle(out)
        data["gateway"] = _report(verdict, out)
        return JSONResponse(data, headers=headers)

    return app


def _current_canary(app: FastAPI, settings: Settings) -> str:
    """One marker per period, not per request.

    The marker sits at the start of the system prompt. A new one on every request
    would change the prompt's first words each time, so the model server could
    never reuse its cached work on the prompt prefix (measured: first word 6-8 s
    instead of under 1 s on this laptop). Rotating hourly keeps the cache warm.
    """
    canary, born = app.state.canary
    if time.monotonic() - born > settings.canary_rotate_s:
        canary = new_canary()
        app.state.canary = (canary, time.monotonic())
    return canary


def _with_canary(messages: list, canary: str) -> list:
    """Put the gateway's marker at the start of the system prompt (or add one)."""
    marker = canary_instruction(canary)
    msgs = [dict(m) if isinstance(m, dict) else m for m in messages]
    first = msgs[0] if msgs else None
    if isinstance(first, dict) and first.get("role") == "system" and isinstance(first.get("content"), str):
        first["content"] = f"{marker}\n{first['content']}"
        return msgs
    return [{"role": "system", "content": marker}, *msgs]


def _event(request: Request, status: int, decision: str, inp: Verdict | None = None,
           out: Verdict | None = None, blocked_at: str | None = None) -> dict:
    """One audit event (gateway/audit.py). No raw prompt: a hash and a masked excerpt."""
    findings = [*(inp.findings if inp else []), *(out.findings if out else [])]
    prompt = getattr(request.state, "prompt", None)
    clf = [f.score for f in findings if f.scanner == "classifier" and f.score is not None]
    started = getattr(request.state, "started", None)
    return {
        "id": request.state.request_id, "ts": now().isoformat(),
        "policy_id": (getattr(request.app.state, "policy", None) or {}).get("id"),
        "policy_version": (getattr(request.app.state, "policy", None) or {}).get("version"),
        "user_id": request.headers.get("x-user-id", "").strip()[:128] or None,
        "role": request.headers.get("x-user-role") or None, "status": status, "decision": decision,
        "blocked_at": blocked_at, "stream": getattr(request.state, "stream", None),
        "latency_ms": round((time.perf_counter() - started) * 1000) if started else None,
        "model": getattr(request.state, "model", None),
        "codes": list(dict.fromkeys(f.code for f in findings)),
        "owasp": sorted({f.owasp for f in findings if f.owasp}),
        "classifier_score": max(clf) if clf else None,
        "findings": [{"code": f.code, "severity": f.severity, "detail": f.detail,
                      "score": f.score} for f in findings],
        "risk": inp.risk if inp else None, "documents": inp.documents if inp else None,
        "masked": inp.masked if inp else None,
        "prompt_sha256": digest(prompt) if prompt is not None else None,
        "excerpt": mask(prompt, frozenset(), {}).text[:200] if prompt is not None else None,
    }


def _codes(findings: list[Finding]) -> str:
    return ",".join(dict.fromkeys(f.code for f in findings))


def _report(inp: Verdict, out: Verdict | None = None) -> dict:
    """Machine-readable summary for the calling app (the browser never sees the gateway)."""
    blocked_at = ("input" if inp.decision is Decision.BLOCK
                  else "output" if out and out.decision is Decision.BLOCK else None)
    findings = [*inp.findings, *(out.findings if out else [])]
    return {"decision": Decision.BLOCK.value if blocked_at else
            ("flagged" if findings else Decision.ALLOW.value),
            "blocked_at": blocked_at,
            "checked": [*inp.ran, *(out.ran if out else [])],
            "documents": inp.documents,
            "masked": {"input": inp.masked, "output": out.masked if out else {}},
            "risk": inp.risk,
            "findings": [{"code": f.code, "severity": f.severity, "detail": f.detail,
                          "owasp": f.owasp} for f in findings]}


def _log_findings(rid: str, stage: str, verdict: Verdict) -> None:
    for f in verdict.findings:
        log.warning("%s %s %s %s %s", rid, stage, f.severity, f.code, f.detail)


def _sse(chunk: dict) -> str:
    return f"data: {json.dumps(chunk)}\n\n"


def risk_points(inp: Verdict, out: Verdict | None, pasted_secrets: int) -> tuple[int, list[str]]:
    """Points this request adds to the user's risk score (design guide, Day 7)."""
    points, reasons = 0, []
    blocked = inp.decision is Decision.BLOCK and any(f.severity == "high" and f.rule != "unavailable"
                                                     for f in inp.findings)
    if blocked:
        points, reasons = POINTS["blocked"], ["message blocked"]
    elif any(f.scanner == "classifier" and f.rule in ("injection", "suspicious") for f in inp.findings):
        points, reasons = POINTS["flagged"], ["message flagged"]
    if pasted_secrets:
        points += POINTS["secret_pasted"]
        reasons.append("secret pasted")
    if out and out.decision is Decision.BLOCK and any(f.scanner == "canary" for f in out.findings):
        points += POINTS["prompt_leak"]
        reasons.append("hidden instructions leaked")
    return points, reasons


async def _settle_risk(engine: RiskEngine | None, user: str, admission: Admission | None,
                       inp: Verdict, out: Verdict | None, pasted: int, rid: str) -> None:
    if not engine:
        return
    if admission is None:  # the store was down at the start (fail-open)
        inp.risk = {"status": "unavailable"}
        return
    points, reasons = risk_points(inp, out, pasted)
    score, level = admission.score, admission.level
    if points:
        try:
            change = await engine.record(user, points, reasons)
        except (RedisError, OSError) as e:
            log.warning("%s risk store unavailable: %s", rid, e)
            inp.risk = {"status": "unavailable"}
            return
        score, level = change.after, change.level
        log.info("%s risk user=%s +%d (%s) %.0f->%.0f level=%d", rid, user, points,
                 ", ".join(reasons), change.before, change.after, level)
        if change.newly_blocked:
            log.warning("%s risk user=%s reached level 3 (Blocked): ALERT", rid, user)
    inp.risk = {"score": round(score, 1), "level": level, "level_name": LEVELS[level],
                "points": points, "reasons": reasons}


def _record(verdict: Verdict, found: dict[str, int], where: str) -> None:
    for kind, n in found.items():
        verdict.masked[kind] = verdict.masked.get(kind, 0) + n
        verdict.findings.append(Finding("pii", "medium", f"{LABELS[kind]} hidden, not {where}",
                                        owasp=PII_OWASP, rule=kind.lower()))


HISTORY_REMOVED = "[Earlier message removed by the security gateway: {why}.]"


async def _scan_history(messages: list, rules: InjectionRules, ctx: ScanContext, verdict: Verdict) -> list:
    """Check every earlier user and assistant turn with the injection rules.

    Only the newest user message goes through the full input pipeline. Earlier turns are sent
    by the app, and a chatbot that keeps the conversation in the browser lets a user forge them
    (an old "user" turn with an attack, or an invented "assistant" reply agreeing to break the
    rules). A turn that matches is replaced by a note instead of refusing the request, so one
    blocked attempt kept in the history does not lock the conversation. No risk points: the
    real turn was scored when it was sent.
    """
    last = max((i for i, m in enumerate(messages) if isinstance(m, dict) and m.get("role") == "user"),
               default=-1)
    out = []
    for i, m in enumerate(messages):
        if i == last or not isinstance(m, dict) or m.get("role") not in ("user", "assistant"):
            out.append(m)
            continue
        content = m.get("content")
        text = content if isinstance(content, str) else json.dumps(content) if content else ""
        found = [f for f in await rules.scan(text, ctx) if f.severity == "high"] if text else []
        if not found:
            out.append(m)
            continue
        why = found[0].detail
        out.append({**m, "content": HISTORY_REMOVED.format(why=why)})
        for f in found:
            verdict.findings.append(Finding("history", "medium", f"earlier {m['role']} message removed: "
                                            f"{f.detail}", owasp=f.owasp, rule=f.rule))
        verdict.documents.append({"title": f"earlier {m['role']} message", "action": "withheld",
                                  "reasons": [why]})
    return out


def _shield_messages(messages: list, shield: Shield, verdict: Verdict) -> list:
    """Mask private data before the model. What people type is always masked; documents
    and tool results follow the role's permission. Secrets are masked for everyone."""
    found: dict[str, int] = {}
    out = []
    for m in messages:
        if not isinstance(m, dict) or not isinstance(m.get("content"), str):
            out.append(m)
            continue
        allowed = shield.allowed if m.get("role") in ("system", "tool") else frozenset()
        r = mask(m["content"], allowed, shield.numbering)
        for kind, n in r.found.items():
            found[kind] = found.get(kind, 0) + n
        out.append({**m, "content": r.text} if r.found else m)
    _record(verdict, found, "sent to the AI")
    return out


async def _guarded_stream(resp: httpx.Response, pipeline: Pipeline, ctx: ScanContext,
                          inp: Verdict, model: str, shield: Shield | None = None, settle=None):
    """Re-stream the answer, scanning the full text so far and holding back a tail.

    The tail is long enough to hold any secret marker or private-data value, so either
    is caught before its first character is released. With the shield on, what is
    released is the masked text, which is stable for everything before the tail.
    """
    hold = max((2 * len(c) for c in ctx.canaries), default=0) + 16
    if shield:
        hold = max(hold, LONGEST_MATCH)
    full, sent, role_sent, finish_reason = "", 0, False, "stop"
    meta: dict = {"id": f"chatcmpl-{ctx.request_id}", "object": "chat.completion.chunk",
                  "created": int(time.time()), "model": model}
    out = Verdict()

    def piece(text: str, finish: str | None = None, extra: dict | None = None) -> str:
        nonlocal role_sent
        delta = {"content": text}
        if not role_sent:
            delta["role"], role_sent = "assistant", True
        chunk = {**meta, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
        return _sse({**chunk, **(extra or {})})

    async for line in resp.aiter_lines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            break
        try:
            chunk = json.loads(data)
        except ValueError:
            continue
        meta.update({k: chunk[k] for k in ("id", "created", "model") if k in chunk})
        choice = (chunk.get("choices") or [{}])[0]
        text = (choice.get("delta") or {}).get("content") or ""
        if text:
            full += text
            out = await pipeline.check(full, ctx)
            if out.decision is Decision.BLOCK:
                break
            shown = _shown(full, shield)
            cut = len(shown) - hold
            if "-----BEGIN" in shown[max(0, sent - 10):]:  # a key block may be very long
                cut = min(cut, shown.index("-----BEGIN", max(0, sent - 10)))
            if cut > sent:
                yield piece(shown[sent:cut])
                sent = cut
        if choice.get("finish_reason"):
            finish_reason = choice["finish_reason"]
            break

    _log_findings(ctx.request_id, "output", out)
    if settle:
        await settle(out)
    if out.decision is Decision.BLOCK:
        yield piece(STOPPED.format(ref=f"REQ-{ctx.request_id[:6]}"), "content_filter",
                    {"gateway": _report(inp, out)})
    else:
        if shield:
            final = mask(full, shield.allowed, shield.numbering)
            _record(out, final.found, "shown to the user")
        yield piece(_shown(full, shield)[sent:], finish_reason, {"gateway": _report(inp, out)})
    yield "data: [DONE]\n\n"


def _shown(text: str, shield: Shield | None) -> str:
    # Masking is repeated on the growing text; a value keeps its placeholder each time.
    return mask(text, shield.allowed, shield.numbering).text if shield else text


def _refusal(body: dict, rid: str, verdict: Verdict) -> JSONResponse:
    message = REFUSAL.format(ref=f"REQ-{rid[:6]}")
    report = _report(verdict)
    headers = {"X-Gateway-Decision": Decision.BLOCK.value,
               "X-Gateway-Findings": _codes(verdict.findings)}
    created = int(time.time())
    if body.get("stream"):
        def events():
            chunk = {"id": f"chatcmpl-{rid}", "object": "chat.completion.chunk", "created": created,
                     "model": body["model"],
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": message},
                                  "finish_reason": "stop"}], "gateway": report}
            yield f"data: {json.dumps(chunk)}\n\n"
            yield "data: [DONE]\n\n"
        return StreamingResponse(events(), media_type="text/event-stream", headers=headers)
    return JSONResponse({
        "id": f"chatcmpl-{rid}", "object": "chat.completion", "created": created,
        "model": body["model"],
        "choices": [{"index": 0, "message": {"role": "assistant", "content": message},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "gateway": report,
    }, headers=headers)


app = create_app()
