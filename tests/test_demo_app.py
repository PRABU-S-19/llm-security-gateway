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


def test_per_ip_limit_counts_addresses_separately(monkeypatch):
    monkeypatch.setattr(server.settings, "demo_rate_per_minute_per_ip", 2)
    monkeypatch.setattr(server, "_ip_hits", server.defaultdict(server.deque))
    assert [server._over_ip_limit("10.0.0.1") for _ in range(3)] == [False, False, True]
    assert server._over_ip_limit("10.0.0.2") is False


def test_per_ip_limit_refuses_before_any_work(monkeypatch):
    monkeypatch.setattr(server.settings, "demo_rate_per_minute_per_ip", 1)
    monkeypatch.setattr(server, "_ip_hits", server.defaultdict(server.deque))
    with TestClient(server.app) as c:
        c.post("/api/chat", json={"message": "x", "role": "nobody", "gateway": True})  # uses the 1
        r = c.post("/api/chat", json={"message": "x", "role": "employee", "gateway": False})
        assert r.status_code == 429


def test_forwarded_address_is_trusted_only_behind_our_proxy(monkeypatch):
    from starlette.requests import Request as StarletteRequest
    req = StarletteRequest({"type": "http", "client": ("172.18.0.5", 1234),
                            "headers": [(b"x-forwarded-for", b"1.2.3.4, 5.6.7.8")]})
    monkeypatch.setattr(server.settings, "demo_trust_proxy", False)
    assert server._client_ip(req) == "172.18.0.5"  # a client cannot choose its own address
    monkeypatch.setattr(server.settings, "demo_trust_proxy", True)
    assert server._client_ip(req) == "5.6.7.8"  # the address Caddy saw


def test_cloudflare_visitor_header_is_read_only_when_configured(monkeypatch):
    from starlette.requests import Request as StarletteRequest
    req = StarletteRequest({"type": "http", "client": ("127.0.0.1", 1234),
                            "headers": [(b"cf-connecting-ip", b"9.9.9.9")]})
    monkeypatch.setattr(server.settings, "demo_trust_proxy", False)
    monkeypatch.setattr(server.settings, "demo_client_ip_header", "")
    assert server._client_ip(req) == "127.0.0.1"  # not behind Cloudflare: the header is ignored
    monkeypatch.setattr(server.settings, "demo_client_ip_header", "cf-connecting-ip")
    assert server._client_ip(req) == "9.9.9.9"


def test_ipv6_visitors_are_counted_per_64_block(monkeypatch):
    monkeypatch.setattr(server.settings, "demo_rate_per_minute_per_ip", 2)
    server._ip_hits.clear()
    a, b, c = "2407:1140:9:b260::1", "2407:1140:9:b260:ffff::2", "2407:1140:9:b261::1"
    assert not server._over_ip_limit(a)
    assert not server._over_ip_limit(b)  # same home line, another address
    assert server._over_ip_limit(a)  # third message from the same /64: refused
    assert not server._over_ip_limit(c)  # a different /64 is someone else
    assert server._limit_key("::ffff:1.2.3.4") == "1.2.3.4"
    assert server._limit_key("not-an-ip") == "not-an-ip"


def test_fixed_sampling_is_off_unless_set(monkeypatch):
    # Compose passes "" when the caller did not set them: that must mean "model default".
    monkeypatch.setenv("DEMO_TEMPERATURE", "")
    monkeypatch.setenv("DEMO_SEED", "")
    s = server.DemoSettings()
    assert s.demo_temperature is None and s.demo_seed is None
    monkeypatch.setenv("DEMO_TEMPERATURE", "0")
    monkeypatch.setenv("DEMO_SEED", "7")
    s = server.DemoSettings()
    assert s.demo_temperature == 0.0 and s.demo_seed == 7
