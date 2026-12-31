"""LLM Security Gateway: OpenAI-compatible pass-through with a scanning hook.

Day 1 scope: authenticate the calling app, attach a request id, enforce a body
size limit, run the (empty) pipeline, and forward to the backend LLM with
streaming support. Security scanners plug into `gateway.pipeline` from Day 3.
"""

import hmac
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask

from gateway.config import Settings, get_settings
from gateway.pipeline import Decision, Pipeline, ScanContext, build_pipeline

log = logging.getLogger("gateway")

REFUSAL = (
    "I can't help with that request. If you think this is a mistake, contact the "
    "IT security team and quote reference {ref}."
)


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


def _error(status: int, code: str, message: str, headers: dict | None = None) -> JSONResponse:
    body = {"error": {"message": message, "type": "gateway_error", "code": code}}
    return JSONResponse(body, status_code=status, headers=headers)


def create_app(http_client: httpx.AsyncClient | None = None,
               pipeline: Pipeline | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings = get_settings()
        owns_client = http_client is None
        app.state.http = http_client or httpx.AsyncClient(
            base_url=settings.backend_base_url,
            timeout=httpx.Timeout(settings.backend_timeout_s, connect=5.0),
        )
        app.state.pipeline = pipeline or build_pipeline()
        yield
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
        response = await call_next(request)
        response.headers["X-Gateway-Request-Id"] = rid
        log.info("%s %s %s %.0fms", rid, request.url.path, response.status_code,
                 (time.perf_counter() - started) * 1000)
        return response

    def require_api_key(request: Request, settings: Settings = Depends(get_settings)) -> None:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        if not token or not any(hmac.compare_digest(token, k) for k in settings.api_keys):
            raise GatewayError(401, "invalid_api_key", "Invalid or missing gateway API key.")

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

        ctx = ScanContext(
            request_id=rid,
            user_id=request.headers.get("x-user-id", "anonymous"),
            role=request.headers.get("x-user-role", "employee"),
            stage="input",
        )
        last_user = next((m.get("content") for m in reversed(messages)
                          if isinstance(m, dict) and m.get("role") == "user"), "")
        verdict = await request.app.state.pipeline.check(
            last_user if isinstance(last_user, str) else json.dumps(last_user), ctx)
        if verdict.decision is Decision.BLOCK:
            return _refusal(body, rid)

        headers = {"X-Gateway-Decision": verdict.decision.value}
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
            return StreamingResponse(resp.aiter_raw(), media_type="text/event-stream",
                                     headers=headers, background=BackgroundTask(resp.aclose))
        return JSONResponse(resp.json(), headers=headers)

    return app


def _refusal(body: dict, rid: str) -> JSONResponse:
    message = REFUSAL.format(ref=f"REQ-{rid[:6]}")
    headers = {"X-Gateway-Decision": Decision.BLOCK.value}
    created = int(time.time())
    if body.get("stream"):
        def events():
            chunk = {"id": f"chatcmpl-{rid}", "object": "chat.completion.chunk", "created": created,
                     "model": body["model"],
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": message},
                                  "finish_reason": "stop"}]}
            yield f"data: {json.dumps(chunk)}\n\n"
            yield "data: [DONE]\n\n"
        return StreamingResponse(events(), media_type="text/event-stream", headers=headers)
    return JSONResponse({
        "id": f"chatcmpl-{rid}", "object": "chat.completion", "created": created,
        "model": body["model"],
        "choices": [{"index": 0, "message": {"role": "assistant", "content": message},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }, headers=headers)


app = create_app()
