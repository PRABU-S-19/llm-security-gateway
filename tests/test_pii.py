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
