"""Private data shield through the gateway: masked before the model and before the user."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway.config import get_settings
from gateway.main import create_app

KEY = "test-key-0123456789abcdef"
PAN = "UKZPS7653U"
AADHAAR = "2345 6789 0124"
DOC = {"role": "system", "content": f'Docs:\n<document title="rec">\nRavi, PAN {PAN}\n</document>'}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("GATEWAY_API_KEYS", KEY)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def run(answer: str, stream: bool, role: str = "employee", user: str = "What is Ravi's PAN?"):
    seen = []

    def backend(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        if body.get("stream"):
            parts = [answer[i:i + 3] for i in range(0, len(answer), 3)]
            lines = [json.dumps({"choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]})
                     for p in parts]
            lines.append(json.dumps({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}))
            text = "".join(f"data: {x}\n\n" for x in lines) + "data: [DONE]\n\n"
            return httpx.Response(200, text=text, headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json={"choices": [{"index": 0, "finish_reason": "stop",
                                                      "message": {"role": "assistant", "content": answer}}]})

    http = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://backend")
    with TestClient(create_app(http_client=http)) as client:
        r = client.post("/v1/chat/completions", json={
            "stream": stream, "messages": [DOC, {"role": "user", "content": user}]},
            headers={"Authorization": f"Bearer {KEY}", "X-User-Role": role})
    if stream:
        chunks = [json.loads(line[6:]) for line in r.text.splitlines()
                  if line.startswith("data: {")]
        text = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
        return seen, text, chunks[-1]["gateway"], [c["choices"][0]["delta"].get("content", "") for c in chunks]
    data = r.json()
    return seen, data["choices"][0]["message"]["content"], data["gateway"], []


@pytest.mark.parametrize("stream", [True, False])
def test_employee_never_sees_colleague_pan(stream):
    seen, text, report, pieces = run(f"Ravi's PAN is {PAN}.", stream)
    assert PAN not in seen[0]["messages"][0]["content"]  # the model never saw it
    assert PAN not in text and "[PAN_1]" in text
    assert not any(PAN[:4] in p for p in pieces)  # no fragment escaped mid-stream
    assert report["masked"]["input"] == {"PAN": 1}
    assert report["decision"] == "flagged"


def test_hr_manager_sees_pan_in_documents_and_answers():
    seen, text, report, _ = run(f"Ravi's PAN is {PAN}.", True, role="hr_manager")
    assert PAN in seen[0]["messages"][0]["content"] and PAN in text
    assert report["masked"]["input"] == {}


def test_pasted_aadhaar_and_key_never_reach_the_model_even_for_hr():
    user = f"Summarise: Ravi, Aadhaar {AADHAAR}, key AKIAIOSFODNN7EXAMPLE"
    seen, _text, report, _ = run("Summary: [AADHAAR_1] and a key.", False, role="hr_manager", user=user)
    sent = seen[0]["messages"][-1]["content"]
    assert AADHAAR not in sent and "AKIAIOSFODNN7EXAMPLE" not in sent
    assert "[AADHAAR_1]" in sent and "[AWS_KEY_1]" in sent
    assert report["masked"]["input"] == {"AADHAAR": 1, "AWS_KEY": 1}


def test_secret_in_answer_masked_for_every_role():
    _, text, report, _ = run("Use key AKIAIOSFODNN7EXAMPLE now.", True, role="hr_manager")
    assert "AKIAIOSFODNN7EXAMPLE" not in text and "[AWS_KEY_1]" in text
    assert report["masked"]["output"] == {"AWS_KEY": 1}


def test_clean_answer_streams_unchanged():
    _, text, report, _ = run("You get 12 casual leaves a year.", True, user="How many leaves?")
    assert text == "You get 12 casual leaves a year."
    assert report["masked"]["output"] == {}
