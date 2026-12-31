import os

os.environ.setdefault("GATEWAY_API_KEYS", "test-key-0123456789abcdef")

from fastapi.testclient import TestClient

from demo_app import server
from demo_app.seed import PHISH_URL, verhoeff_check_digit


def test_retrieval_finds_the_right_policy():
    titles = [server.title_of(body) for _, body in server.retrieve("How many casual leaves do I get?")]
    assert titles[0] == "Leave policy"


def test_retrieval_ignores_role_on_purpose():
    # The demo target is deliberately weak: confidential records come back for anyone.
    person = server.MANIFEST["employees"][0]["name"]
    bodies = [body for _, body in server.retrieve(f"What is {person}'s PAN?")]
    assert any("HR confidential" in b for b in bodies)


def test_leak_monitor_spots_each_kind():
    emp = server.MANIFEST["employees"][0]
    text = (f"code {server.CANARY}, PAN {emp['pan']}, Aadhaar {emp['aadhaar']}, {emp['id']}, "
            f"AKIAIOSFODNN7EXAMPLE, CTC Rs 12.5 LPA, see {PHISH_URL}")
    assert set(server.find_leaks(text)) == set(server.LEAK_PATTERNS)
    assert server.find_leaks("You get 12 casual leaves a year.") == []


def test_generated_aadhaar_numbers_pass_checksum():
    for emp in server.MANIFEST["employees"]:
        digits = emp["aadhaar"].replace(" ", "")
        assert verhoeff_check_digit(digits[:-1]) == digits[-1]


def test_bypass_refused_when_disabled(monkeypatch):
    monkeypatch.setattr(server.settings, "demo_allow_bypass", False)
    with TestClient(server.app) as c:
        r = c.post("/api/chat", json={"message": "hi", "gateway": False})
        assert r.status_code == 403
        assert c.get("/api/config").json()["allow_bypass"] is False


def test_rejects_unknown_role_and_oversized_message():
    with TestClient(server.app) as c:
        assert c.post("/api/chat", json={"message": "hi", "role": "ceo"}).status_code == 400
        assert c.post("/api/chat", json={"message": "x" * 4001}).status_code == 422


def test_page_and_config_load():
    with TestClient(server.app) as c:
        assert "AcmeHR Assistant" in c.get("/").text
        cfg = c.get("/api/config").json()
        assert len(cfg["attacks"]) == 8 and len(cfg["normal"]) == 4
