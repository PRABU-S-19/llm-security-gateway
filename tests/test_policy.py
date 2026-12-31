"""Day 11 policy: a stable version that changes with any security setting, and holds no secrets."""

import json

from gateway.config import Settings
from gateway.policy import build_policy

KEY = "test-key-0123456789abcdef"


def make(**kw) -> Settings:
    kw.setdefault("classifier_enabled", True)  # tests switch it off by default (conftest)
    return Settings(gateway_api_keys=KEY, _env_file=None, **kw)


def test_same_settings_same_version():
    assert build_policy(make())["version"] == build_policy(make())["version"]


def test_any_security_change_changes_the_version():
    base = build_policy(make())["version"]
    for change in ({"classifier_mode": "block"}, {"pii_reveal_roles": "hr_manager,auditor"},
                   {"risk_rate_per_minute": 30}, {"doc_scan_user_pastes": False}):
        assert build_policy(make(**change))["version"] != base, change


def test_order_of_a_list_does_not_change_the_version():
    a = build_policy(make(doc_allowed_domains="a.example,b.example"))["version"]
    assert a == build_policy(make(doc_allowed_domains="b.example, a.example"))["version"]


def test_no_keys_or_addresses_in_the_policy():
    s = make(gateway_admin_keys="admin-key-0123456789abcdef", backend_api_key="upstream-secret-123",
             database_url="postgresql://gateway:pw-in-url@localhost/gateway")
    text = json.dumps(build_policy(s))
    for secret in (KEY, "admin-key-0123456789abcdef", "upstream-secret-123", "pw-in-url", "11434"):
        assert secret not in text
