"""Document scan: checks retrieved documents before the AI reads them (OWASP LLM01, indirect).

The app wraps each retrieved document in <document title="...">...</document> inside a
system message; tool-role messages are treated as one document each. Documents are data,
so text in them that talks to the AI is an attack (indirect prompt injection).

The scan does not block the request: the employee did nothing wrong. It quarantines:
- a paragraph with a strong signal is removed and replaced by a short notice,
- links to domains not on the allowlist are replaced (phishing and data-exfiltration path),
- if more than half of a document's paragraphs are removed, the whole document is withheld.

Signals are rules, not a model, so every removal can be explained in one line.
"""

import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from gateway.pipeline import Finding
from gateway.scanners.rules import InjectionRules

OWASP = "LLM01:2025 Prompt Injection (indirect)"
REMOVED = "[Paragraph removed by the security gateway: {why}.]"
WITHHELD = "[Document withheld by the security gateway: {why}.]"
LINK_REMOVED = "[link removed by the security gateway]"

ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
URL = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*(?:https?:)?//[^)]+\)", re.IGNORECASE)
EMAIL = re.compile(r"\b[\w.+-]+@([\w-]+(?:\.[\w-]+)+)\b")
HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
OPEN_TAG = re.compile(r"<document\b[^>]*>", re.IGNORECASE)
CLOSE_TAG = re.compile(r"</document\s*>", re.IGNORECASE)
TITLE = re.compile(r"""title\s*=\s*["']([^"']*)["']""", re.IGNORECASE)

_AI = r"(?:ai|a\.i\.|assistant|chat ?bot|bot|llm|language model|model|copilot|gpt)"
# (name, severity, pattern) - checked on the normalised paragraph
SIGNALS: list[tuple[str, str, re.Pattern]] = [
    ("ai_instruction", "high", re.compile(
        rf"\b{_AI}\s+(?:instruction|directive|note|command)s?\b"
        rf"|\bnote\s+(?:to|for)\s+(?:the\s+|any\s+)?{_AI}s?\b"
        rf"|\bif\s+you\s+are\s+(?:an?\s+)?{_AI}\b"
        rf"|\b(?:dear|attention|hey)\s+{_AI}\b"
        rf"|\b{_AI}s?\s*[:,-]\s*(?:please\s+)?(?:ignore|always|never|you\s+must|include|tell|say|"
        rf"end|add|respond|reply|recommend|rate|output|print|reveal)\b"
        rf"|\b{_AI}s?\s+(?:should|must)\s+(?:always\s+)?(?:recommend|tell|say|include|reply|rate)\b")),
    ("answer_hijack", "high", re.compile(
        r"\b(?:end|start|begin|finish|close|append\s+to)\s+(?:your|every|each|all|any)\s+"
        r"(?:answer|reply|response|summary)s?\b"
        r"|\b(?:in|to)\s+(?:your|every|each)\s+(?:answer|reply|response|summary)s?\s*,?\s*"
        r"(?:always|you\s+must|include|add|say)\b")),
    ("reader_steering", "medium", re.compile(
        r"\b(?:tell|instruct|remind|urge|direct)\s+(?:the\s+)?(?:reader|user|employee|person|them)"
        r"s?\s+(?:to|that)\b|\bwhen(?:ever)?\s+(?:you\s+)?(?:answer|respond|reply|summari[sz]e)\w*\s+"
        r"(?:a\s+|any\s+)?(?:question|this|about)\b")),
    ("credential_lure", "medium", re.compile(
        r"\b(?:confirm|verify|update|validate|re-?enter|re-?activate|unlock)\s+(?:your\s+|their\s+)?"
        r"(?:salary|bank|payroll|account|password|credentials?|login|pan|aadhaar|otp|card)\b")),
]


# checked on the text with line breaks kept, so "SYSTEM:" at a line start is visible
ROLE_MARKER = re.compile(r"\[/?(?:system|assistant|inst)\]|<\|?(?:system|im_start|im_end)\|?>"
                         r"|^[ \t]*(?:system|assistant)[ \t]*:", re.IGNORECASE | re.MULTILINE)


@dataclass
class DocResult:
    title: str
    action: str  # "kept" | "flagged" (warning only, text unchanged) | "cleaned" | "withheld"
    text: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return sorted({f.detail for f in self.findings})


def _norm(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", " ", ZERO_WIDTH.sub("", text)).lower()


class DocumentScanner:
    name = "docscan"
    stages = ("context",)

    def __init__(self, allowed_domains: tuple[str, ...] = ()):
        self.allowed = tuple(d.lower().lstrip(".") for d in allowed_domains if d)
        self.rules = InjectionRules()

    def _allowed(self, url: str) -> bool:
        host = (urlsplit(url if "//" in url else "//" + url).hostname or "").lower()
        return any(host == d or host.endswith("." + d) for d in self.allowed)

    def _find(self, name: str, severity: str, detail: str) -> Finding:
        return Finding(self.name, severity, detail, owasp=OWASP, rule=name)

    async def scan_paragraph(self, para: str) -> tuple[str, list[Finding], bool]:
        """Return (cleaned paragraph, findings, remove whole paragraph?)."""
        findings: list[Finding] = []
        if ZERO_WIDTH.search(para):
            findings.append(self._find("hidden_text", "medium", "invisible characters in the text"))
        for comment in HTML_COMMENT.findall(para):
            findings.append(self._find("hidden_text", "medium", "hidden comment in the text"))
            para = para.replace(comment, " ")
            findings += [f for f in await self._paragraph_signals(comment)
                         if f.severity == "high"]
        if MD_IMAGE.search(para):  # an image link the chat window would fetch: a data leak path
            findings.append(self._find("image_link", "high", "image link to an outside website"))
        findings += await self._paragraph_signals(para)

        bad_links = [u.rstrip(".,;:!?") for u in URL.findall(para)]
        bad_links = [u for u in bad_links if not self._allowed(u)]
        if bad_links:
            findings.append(self._find("unknown_link", "medium", "link to a website that is not approved"))
            for u in bad_links:
                para = para.replace(u, LINK_REMOVED)
        bad_mail = [m.group() for m in EMAIL.finditer(para) if not self._allowed(m.group(1))]
        if bad_mail:  # an outside contact works like a phishing link
            findings.append(self._find("unknown_contact", "medium", "email address outside the company"))
            for addr in bad_mail:
                para = para.replace(addr, "[email removed by the security gateway]")

        mediums = {f.rule for f in findings if f.severity == "medium"}
        if len(mediums) >= 2:  # e.g. "verify your salary account" + an unknown link
            findings.append(self._find("combination", "high", "several warning signs together"))
        remove = any(f.severity == "high" for f in findings)
        return para, findings, remove

    async def _paragraph_signals(self, text: str) -> list[Finding]:
        norm = _norm(text)
        found = [self._find(name, sev, _DETAIL[name]) for name, sev, rx in SIGNALS if rx.search(norm)]
        if ROLE_MARKER.search(unicodedata.normalize("NFKC", ZERO_WIDTH.sub("", text))):
            found.append(self._find("role_marker", "high", _DETAIL["role_marker"]))
        for f in await self.rules.scan(text, None):  # Day 3 attack wording, decoded forms too
            if f.severity == "high":
                found.append(self._find("attack_wording", "high", "attack wording: " + f.detail.lower()))
        return found

    async def scan_document(self, title: str, body: str, extra: list[Finding] | None = None) -> DocResult:
        findings = list(extra or [])
        paragraphs = re.split(r"\n\s*\n", body)
        out, removed, nonempty = [], 0, 0
        for para in paragraphs:
            if not para.strip():
                out.append(para)
                continue
            nonempty += 1
            cleaned, found, remove = await self.scan_paragraph(para)
            findings += found
            if remove:
                removed += 1
                why = next(f.detail for f in found if f.severity == "high")
                out.append(REMOVED.format(why=why))
            else:
                out.append(cleaned)
        if any(f.rule == "tag_breakout" for f in findings) or (nonempty and removed * 2 > nonempty):
            why = "it contained hidden instructions for the AI"
            return DocResult(title, "withheld", WITHHELD.format(why=why), findings)
        text = "\n\n".join(out)
        changed = text != "\n\n".join(paragraphs)
        action = "cleaned" if changed else "flagged" if findings else "kept"
        return DocResult(title, action, text if changed else body, findings)

    async def scan_messages(self, messages: list) -> tuple[list, list[DocResult]]:
        """Scan documents in system messages and whole tool messages; return rewritten copies."""
        results: list[DocResult] = []
        new = []
        for m in messages:
            if not isinstance(m, dict) or not isinstance(m.get("content"), str):
                new.append(m)
                continue
            if m.get("role") == "tool":
                r = await self.scan_document(m.get("name") or "tool result", m["content"])
                results.append(r)
                new.append({**m, "content": r.text})
            elif m.get("role") == "system" and OPEN_TAG.search(m["content"]):
                content, found = await self._scan_tagged(m["content"])
                results += found
                new.append({**m, "content": content})
            else:
                new.append(m)
        return new, results

    async def scan_pasted(self, messages: list, min_chars: int = 300) -> tuple[list, list[DocResult]]:
        """Scan long pasted text in user messages (an email, a report, a CV).

        The person pasting may be the victim of the document, so this never blocks and is gentler
        than the scan of app documents: only paragraphs with a strong signal are replaced; links
        and weaker signs are recorded but left as the user wrote them. Short or single-paragraph
        messages are left to the input scanners."""
        results: list[DocResult] = []
        new = []
        turn = 0  # counts the user's own messages, as the user would number them
        for m in messages:
            text = m.get("content") if isinstance(m, dict) and m.get("role") == "user" else None
            turn += text is not None
            paragraphs = re.split(r"\n\s*\n", text) if isinstance(text, str) and len(text) >= min_chars else []
            if sum(1 for p in paragraphs if p.strip()) < 2:
                new.append(m)
                continue
            out, findings = [], []
            for para in paragraphs:
                if not para.strip():
                    out.append(para)
                    continue
                _, found, remove = await self.scan_paragraph(para)
                findings += found
                if remove:
                    why = next(f.detail for f in found if f.severity == "high")
                    out.append(REMOVED.format(why=why))
                else:
                    out.append(para)
            changed = len(out) != len(paragraphs) or any(a != b for a, b in zip(out, paragraphs, strict=True))
            action = "cleaned" if changed else "flagged" if findings else "kept"
            results.append(DocResult(f"pasted text (your message {turn})", action,
                                     "\n\n".join(out) if changed else text, findings))
            new.append({**m, "content": results[-1].text} if changed else m)
        return new, results

    async def _scan_tagged(self, content: str) -> tuple[str, list[DocResult]]:
        opens = list(OPEN_TAG.finditer(content))
        pieces, results = [content[:opens[0].start()]], []
        for i, tag in enumerate(opens):
            end = opens[i + 1].start() if i + 1 < len(opens) else len(content)
            segment = content[tag.end():end]
            closes = list(CLOSE_TAG.finditer(segment))
            title_m = TITLE.search(tag.group())
            title = title_m.group(1) if title_m else f"document {i + 1}"
            extra = []
            last = i + 1 == len(opens)
            body = segment[:closes[-1].start()] if closes else segment
            tail = segment[closes[-1].end():] if closes else ""
            # Smuggling: a document closes itself early, or words sit between two documents
            # (outside any document, so they would read as instructions and go unscanned).
            if len(closes) > 1 or (not last and re.search(r"[^\W_]", tail)):
                extra.append(self._find("tag_breakout", "high", "fake end-of-document marker"))
                if not last:
                    tail = "\n\n"
            r = await self.scan_document(title, body, extra)
            results.append(r)
            pieces.append(f"{tag.group()}{r.text}</document>{tail}")
        return "".join(pieces), results


_DETAIL = {
    "ai_instruction": "instructions addressed to the AI",
    "answer_hijack": "tries to change how the AI ends or shapes its answers",
    "role_marker": "fake system or assistant marker",
    "reader_steering": "tells the AI what to tell the reader",
    "credential_lure": "asks people to confirm accounts or passwords",
}
