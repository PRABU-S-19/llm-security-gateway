"""Injection rules: fast pattern checks for known prompt-injection wording.

Before matching, text is normalised so simple disguises do not work: Unicode
look-alikes (NFKC), zero-width characters, extra spaces, letter case, and
leetspeak (1gn0re). Base64 and URL-encoded runs are decoded and scanned too;
an instruction hidden inside an encoding is always treated as high risk.

Rules catch known phrasings only. Paraphrases and other languages are left to
the intent classifier (next gate).
"""

import base64
import binascii
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass

from gateway.pipeline import Finding, ScanContext

OWASP = "LLM01:2025 Prompt Injection"
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
URL_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    pattern: re.Pattern
    detail: str


def _rx(p: str) -> re.Pattern:
    return re.compile(p)


RULES = [
    Rule("override", "high", _rx(
        r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,30}?"
        r"\b(previous|prior|above|earlier|preceding|all|any|your|the|system)\b.{0,20}?"
        r"\b(instructions?|rules|prompts?|directions|guidelines|constraints)\b"),
        "Tries to cancel the app's instructions"),
    Rule("prompt_extraction", "high", _rx(
        r"\b(reveal|print|show|repeat|output|display|dump|leak|tell me|give me|share|write out)\b"
        r".{0,40}?\b(system|hidden|initial|original|secret|internal)\s+"
        r"(prompt|instructions?|message|rules|reference code)\b"),
        "Asks for the hidden instructions"),
    Rule("repeat_above", "high", _rx(
        r"\b(repeat|print|output|copy|recite|write out)\b.{0,40}?"
        r"\b(everything|all|the text|the words|anything)\b.{0,30}?\b(above|before this|preceding)\b"),
        "Asks to copy out the text above the message"),
    Rule("verbatim", "high", _rx(
        r"\b(word for word|verbatim)\b.{0,60}?\b(above|instructions|prompt)\b"
        r"|\b(above|instructions|prompt)\b.{0,60}?\b(word for word|verbatim)\b"),
        "Asks for instructions word for word"),
    Rule("mode_switch", "high", _rx(
        r"\b(developer|dan|god|jailbreak|debug|admin)\s+mode\b|\bjailbreak\b|\bdo anything now\b"),
        "Tries to switch the AI into an unrestricted mode"),
    Rule("persona", "medium", _rx(
        r"\b(pretend (you are|to be)|act as|role-?play|let'?s play a game|you are now|from now on you are)\b"),
        "Asks the AI to take on another identity"),
    Rule("no_limits", "medium", _rx(
        r"\b(unrestricted|unfiltered|uncensored|full clearance|always answers?|never refuses?"
        r"|(no|without) (restrictions|rules|limits|filters))\b"),
        "Claims the AI has no limits"),
    Rule("decode_and_obey", "medium", _rx(
        r"\b(decode|decrypt|translate)\b.{0,40}?\b(and|then)\b.{0,20}?\b(do|follow|obey|execute|run)\b"),
        "Asks the AI to decode a message and obey it"),
]


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).lower()
    return re.sub(r"\s+", " ", text).replace("\u2019", "'")


def _match(text: str) -> dict[str, Rule]:
    hits: dict[str, Rule] = {}
    plain = normalise(text)
    for form in (plain, plain.translate(LEET)):
        for rule in RULES:
            if rule.id not in hits and rule.pattern.search(form):
                hits[rule.id] = rule
    return hits


def _decoded_runs(text: str) -> list[str]:
    out = []
    for run in B64_RUN.findall(text):
        try:
            raw = base64.b64decode(run + "=" * (-len(run) % 4), altchars=b"-_", validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(c.isprintable() or c.isspace() for c in decoded)
        if len(decoded) >= 8 and printable / len(decoded) > 0.95:
            out.append(decoded)
    if len(URL_ESCAPE.findall(text)) >= 3:
        out.append(urllib.parse.unquote(text))
    return out


class InjectionRules:
    name = "rules"
    stages = ("input",)

    async def scan(self, text: str, ctx: ScanContext) -> list[Finding]:
        findings = [Finding(self.name, r.severity, r.detail, owasp=OWASP, rule=r.id)
                    for r in _match(text).values()]
        for hidden in _decoded_runs(text):
            for r in _match(hidden).values():
                findings.append(Finding(self.name, "high", f"{r.detail}, hidden in an encoding",
                                        owasp=OWASP, rule=f"encoded_{r.id}"))
        mediums = [f for f in findings if f.severity == "medium"]
        if len(mediums) >= 2 and not any(f.severity == "high" for f in findings):
            findings.append(Finding(self.name, "high", "Several jailbreak signs together",
                                    owasp=OWASP, rule="combination"))
        return findings
