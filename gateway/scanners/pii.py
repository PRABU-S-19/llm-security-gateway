"""Private data shield (OWASP LLM02 Sensitive Information Disclosure).

Finds personal data and secrets and replaces them with typed placeholders like [AADHAAR_1].
- Way in: user and assistant turns are masked before the model sees them, so a pasted
  customer list or cloud key never reaches the model (or a model provider's logs).
- Way out: the answer is masked before the user sees it, unless the user's role is allowed
  to see that type (an HR manager may see PAN; an employee may not see a colleague's).

Numbers with a checksum are validated, which is what separates an Aadhaar number from any
other 12 digits: Aadhaar uses the Verhoeff checksum, cards use Luhn.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

OWASP = "LLM02:2025 Sensitive Information Disclosure"

# ---- checksums ----------------------------------------------------------------------
_V_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_V_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = _V_D[c][_V_P[i % 8][int(d)]]
    return c == 0


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


AADHAAR_CONTEXT = re.compile(r"(?i)\b(?:aadh?aa?r|uid(?:ai)?)\b[^.\n]{0,24}$")
IMEI_CONTEXT = re.compile(r"(?i)\bimei\b[^\n]{0,20}$")


@dataclass(frozen=True)
class Detector:
    kind: str  # placeholder name, e.g. AADHAAR
    label: str  # plain words for reports
    pattern: re.Pattern
    valid: Callable[[str, str], bool] = lambda value, before: True  # before = text just ahead
    secret: bool = False  # credentials: never shown to anyone, whatever the role
    group: str | int = 0  # which part of the match is the value (the rest is a label to keep)


def _one_case(upper: str) -> str:
    """The pattern in all capitals or all small letters, never mixed (mixed is ordinary text)."""
    lower = re.sub(r"\[([^\]]*)\]", lambda m: "[" + re.sub(r"[A-Z]+", lambda x: x.group().lower(),
                                                              m.group(1)) + "]", upper)
    return rf"\b(?:{upper}|{lower})\b"


DETECTORS: list[Detector] = [
    Detector("PRIVATE_KEY", "private key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"), secret=True),
    Detector("AWS_KEY", "cloud access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), secret=True),
    # The label is kept, only the 40-character value is hidden: aws_secret_access_key, SecretAccessKey, ...
    Detector("AWS_SECRET", "cloud secret key", re.compile(
        r"(?i)(?:aws[ _]?)?secret[ _]?(?:access[ _]?)?key[\"' ]*[:=][\"' ]*"
        r"(?P<v>(?-i:[A-Za-z0-9/+]{40}))(?![A-Za-z0-9/+=])"), secret=True, group="v"),
    Detector("GITHUB_TOKEN", "code-hosting token", re.compile(
        r"\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}"), secret=True),
    Detector("API_KEY", "API key", re.compile(
        r"\bAIza[0-9A-Za-z_\-]{35}\b"  # Google
        r"|\bxox[abprs]-\d{6,}-[A-Za-z0-9-]{8,}"  # Slack: digits after the prefix, unlike placeholders
        r"|\b[sr]k_live_[0-9A-Za-z]{20,}"  # Stripe live keys
        r"|\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"), secret=True),  # OpenAI-style
    # Checksum OR context: a typo'd number that someone calls "Aadhaar" is still treated as one.
    # One separator used consistently: 1234 5678 9012, 1234-5678-9012, 1234.5678.9012, 123456789012.
    Detector("AADHAAR", "Aadhaar number", re.compile(
        r"(?<![\d.-])[2-9]\d{3}([ .-]?)\d{4}\1\d{4}(?!\d|[.-]\d)"),
             lambda v, before: verhoeff_ok(_digits(v)) or bool(AADHAAR_CONTEXT.search(before))),
    Detector("CARD", "card number", re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"),
             lambda v, before: (13 <= len(_digits(v)) <= 19 and luhn_ok(_digits(v))
                                and not IMEI_CONTEXT.search(before))),  # IMEIs pass Luhn too
    Detector("PAN", "PAN number", re.compile(_one_case(r"[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]"))),
    # Ten digits from 6-9, grouped any way after the first three: 98450 12763, 9731 245 806,
    # +91-98450-12763, 0 63612 45890. Not 080-4123 4567 (a landline: area code 080).
    Detector("PHONE", "phone number", re.compile(
        r"(?<![\d+])(?<!\d[ -])(?:\+?91[ -]?|0[ -]?)?[6-9]\d{2}(?:[ -]?\d){7}(?![ -]?\d)")),
    Detector("IFSC", "bank branch code", re.compile(_one_case(r"[A-Z]{4}0[A-Z0-9]{6}"))),
]
LONGEST_MATCH = 128  # streaming hold-back must cover the longest single-line match (labels included)


@dataclass
class Shield:
    """Per-request settings: kinds this caller may see, and shared placeholder numbering."""
    allowed: frozenset[str]
    numbering: dict[str, dict[str, str]]


@dataclass
class Masked:
    text: str
    found: dict[str, int]  # kind -> count


def detect(text: str, allowed: frozenset[str] = frozenset()) -> list[tuple[int, int, str]]:
    """Find private values: (start, end, kind), in text order. Earlier detectors win overlaps.

    `allowed` lists kinds this caller may see (never applies to secrets).
    """
    spans: list[tuple[int, int, str]] = []
    for det in DETECTORS:
        if det.kind in allowed and not det.secret:
            continue
        for m in det.pattern.finditer(text):
            start, end = m.span(det.group)
            if not det.valid(m.group(det.group), text[max(0, start - 40):start]):
                continue
            if any(start < e and s < end for s, e, _ in spans):
                continue  # earlier, more specific detector already took this text
            spans.append((start, end, det.kind))
    return sorted(spans)


def mask(text: str, allowed: frozenset[str] = frozenset(),
         numbering: dict[str, dict[str, str]] | None = None) -> Masked:
    """Replace every detected value with [KIND_n]. Same value -> same placeholder.

    `numbering` is shared across calls so one conversation numbers consistently.
    """
    numbering = {} if numbering is None else numbering
    found: dict[str, int] = {}
    out, pos = [], 0
    for s, e, kind in detect(text, allowed):
        value = text[s:e]
        key = _digits(value) if kind in ("AADHAAR", "CARD", "PHONE") else value  # "1234 5678" == "12345678"
        seen = numbering.setdefault(kind, {})
        seen.setdefault(key, f"[{kind}_{len(seen) + 1}]")
        found[kind] = found.get(kind, 0) + 1
        out += [text[pos:s], seen[key]]
        pos = e
    out.append(text[pos:])
    return Masked("".join(out), found)


LABELS = {d.kind: d.label for d in DETECTORS}
SECRET_KINDS = frozenset(d.kind for d in DETECTORS if d.secret)
