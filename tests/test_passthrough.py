import json

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway.config import get_settings
from gateway.main import create_app
from gateway.pipeline import Finding, Pipeline, ScanContext

KEY = "test-key-0123456789abcdef"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("GATEWAY_API_KEYS", KEY)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def fake_backend(seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"object": "list", "data": [{"id": "llama3.2:1b"}]})
        body = json.loads(request.content)
        if body.get("stream"):
            async def sse():
                yield b'data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n'
                yield b'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
                yield b"data: [DONE]\n\n"
            return httpx.Response(200, content=sse(), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant",
                                                                  "content": "Hello"}}]})
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://backend/v1")


def client(seen, pipeline=None):
    return TestClient(create_app(http_client=fake_backend(seen), pipeline=pipeline))


AUTH = {"Authorization": f"Bearer {KEY}"}
MSG = {"messages": [{"role": "user", "content": "How many casual leaves do I get?"}]}


def test_rejects_missing_or_wrong_key():
    with client([]) as c:
        assert c.post("/v1/chat/completions", json=MSG).status_code == 401
        r = c.post("/v1/chat/completions", json=MSG, headers={"Authorization": "Bearer wrong"})
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "invalid_api_key"


def test_forwards_and_sets_default_model_without_leaking_client_key():
    seen = []
    with client(seen) as c:
        r = c.post("/v1/chat/completions", json=MSG, headers=AUTH)
    assert r.status_code == 200
    assert r.json()["choices"][0]["message"]["content"] == "Hello"
    assert r.headers["X-Gateway-Decision"] == "allow"
    assert r.headers["X-Gateway-Request-Id"]
    sent = seen[0]
    assert json.loads(sent.content)["model"] == "llama3.2:1b"
    assert KEY not in sent.headers.get("authorization", "")


def test_streams_sse_through():
    stream_req = {**MSG, "stream": True}
    with client([]) as c, c.stream("POST", "/v1/chat/completions", json=stream_req,
                                   headers=AUTH) as r:
        text = "".join(r.iter_text())
    assert r.status_code == 200
    assert '"content": "Hello"' in text and "[DONE]" in text  # held back, then released


def test_rejects_oversized_and_malformed_bodies():
    with client([]) as c:
        big = {"messages": [{"role": "user", "content": "x" * 70_000}]}
        assert c.post("/v1/chat/completions", json=big, headers=AUTH).status_code == 413
        r = c.post("/v1/chat/completions", content=b"{not json", headers=AUTH)
        assert r.status_code == 400
        assert c.post("/v1/chat/completions", json={"messages": []}, headers=AUTH).status_code == 400


def test_blocking_scanner_returns_refusal_and_skips_backend():
    class AlwaysBlock:
        name = "always_block"

        async def scan(self, text: str, ctx: ScanContext):
            return [Finding(scanner=self.name, severity="high")]

    seen = []
    with client(seen, pipeline=Pipeline([AlwaysBlock()])) as c:
        r = c.post("/v1/chat/completions", json=MSG, headers=AUTH)
    assert r.status_code == 200
    assert r.headers["X-Gateway-Decision"] == "blocked"
    assert "can't help" in r.json()["choices"][0]["message"]["content"]
    assert seen == []


def test_backend_down_returns_502():
    def boom(request):
        raise httpx.ConnectError("refused")
    down = httpx.AsyncClient(transport=httpx.MockTransport(boom), base_url="http://backend/v1")
    with TestClient(create_app(http_client=down)) as c:
        r = c.post("/v1/chat/completions", json=MSG, headers=AUTH)
        assert r.status_code == 502
        assert c.get("/health").status_code == 503
