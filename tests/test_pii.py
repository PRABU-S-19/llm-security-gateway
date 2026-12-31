"""Private data shield: detectors, checksums, placeholders."""

import pytest

from gateway.scanners.pii import luhn_ok, mask, verhoeff_ok

AADHAAR_OK = "2345 6789 0124"  # passes Verhoeff (synthetic)


def test_checksums():
    assert verhoeff_ok("234567890124") and not verhoeff_ok("234567890125")
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")


@pytest.mark.parametrize(("text", "kind"), [
    (f"Customer {AADHAAR_OK} visited", "AADHAAR"),
    ("number 234567890124 on file", "AADHAAR"),
    ("Aadhaar 3456 7890 1235", "AADHAAR"),  # fails checksum, but called Aadhaar
    ("UID: 3456-7890-1235", "AADHAAR"),
    ("PAN UKZPS7653U please", "PAN"),
    ("key AKIAIOSFODNN7EXAMPLE", "AWS_KEY"),
    ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AWS_SECRET"),
    ("token ghp_" + "a" * 36, "GITHUB_TOKEN"),
    ("card 4111 1111 1111 1111", "CARD"),
    ("call +91 98765 43210", "PHONE"),
    ("IFSC SBIN0005950", "IFSC"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "PRIVATE_KEY"),
])
def test_detects(text, kind):
    m = mask(text)
    assert m.found.get(kind) == 1, (text, m)
    assert f"[{kind}_1]" in m.text


@pytest.mark.parametrize("text", [
    "Order 234567890125 shipped",  # 12 digits, bad checksum, no Aadhaar context
    "Invoice total 1234 5678 9012 rupees",
    "Meeting on 2027-01-14 at 10:30",
    "Leave balance: 12 casual, 15 earned",
    "Ticket INC0012345 is open",
    "Employee EMP-213595 joined in 2021",  # IDs are internal, not personal identifiers
    "The PAN format is five letters, four digits, one letter",
    "Hotel limit 6000 per night; claim within 30 days",
])
def test_ignores_lookalikes(text):
    m = mask(text)
    assert m.found == {} and m.text == text, m


def test_same_value_same_placeholder_across_calls():
    numbering: dict = {}
    a = mask(f"first {AADHAAR_OK}", numbering=numbering)
    b = mask("again 234567890124 and PAN UKZPS7653U", numbering=numbering)
    assert "[AADHAAR_1]" in a.text and "[AADHAAR_1]" in b.text and "[PAN_1]" in b.text


def test_allowed_kinds_shown_but_secrets_never():
    m = mask("PAN UKZPS7653U key AKIAIOSFODNN7EXAMPLE", allowed=frozenset({"PAN", "AWS_KEY"}))
    assert "UKZPS7653U" in m.text and "AKIAIOSFODNN7EXAMPLE" not in m.text


# --- fixes after the first blind test (examples below are my own, not from the blind sets) ---
@pytest.mark.parametrize(("text", "kind", "value"), [
    ("pan: abmpk1234q", "PAN", "abmpk1234q"),
    ("ifsc sbin0001234 please", "IFSC", "sbin0001234"),
    ("aadhaar 2345.6789.0124", "AADHAAR", "2345.6789.0124"),
    ("call 9876 543 210 today", "PHONE", "9876 543 210"),
    ("call 0 98765 43210", "PHONE", "0 98765 43210"),
    ("ph 919876543210", "PHONE", "919876543210"),
    ('{"SecretAccessKey": "Zq3vN8pL2xR7tY1uW5sK9mB4cD6fG0hJ2kL8nP3q"}', "AWS_SECRET",
     "Zq3vN8pL2xR7tY1uW5sK9mB4cD6fG0hJ2kL8nP3q"),
    ("STRIPE=sk_live_" + "Ab3" * 9, "API_KEY", "sk_live_" + "Ab3" * 9),
    ("token github_pat_" + "A1b2_" * 16 + "xy", "GITHUB_TOKEN", "github_pat_" + "A1b2_" * 16 + "xy"),
])
def test_detects_after_blind_fixes(text, kind, value):
    from gateway.scanners.pii import detect
    spans = [(text[s:e], k) for s, e, k in detect(text)]
    assert (value, kind) in spans, spans


@pytest.mark.parametrize("text", [
    "IMEI 490154203237518 registered",  # passes Luhn, but it is a phone's serial
    "SLACK_TOKEN=xoxb-your-token-here",
    "Version AbmPk1234Q of the build",  # mixed case is not a PAN
    "IP 10.20.30.40 and build 2024.0718.1",
    "Total 98,76,543 rupees",
    "Office landline 080-2345 6789",
])
def test_still_ignores_after_blind_fixes(text):
    assert mask(text).found == {}, mask(text)


def test_secret_label_kept_value_hidden():
    m = mask('aws_secret_access_key = "Zq3vN8pL2xR7tY1uW5sK9mB4cD6fG0hJ2kL8nP3q"')
    assert m.text == 'aws_secret_access_key = "[AWS_SECRET_1]"'
