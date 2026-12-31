"""Scanner interface and pipeline.

A scanner declares the stages it runs at ("input", "context", "output").
Any "high" finding blocks; "medium" findings are reported but allowed.
"""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol


class Decision(StrEnum):
    ALLOW = "allow"
    REDACT = "redacted"
    BLOCK = "blocked"


@dataclass(frozen=True)
class Finding:
    scanner: str
    severity: str  # "low" | "medium" | "high"
    detail: str = ""
    score: float | None = None
    owasp: str | None = None
    rule: str = ""

    @property
    def code(self) -> str:
        return f"{self.scanner}/{self.rule}" if self.rule else self.scanner


@dataclass
class ScanContext:
    request_id: str
    user_id: str
    role: str
    stage: str  # "input" | "context" | "output"
    canaries: tuple[str, ...] = ()  # secret markers that must never appear in an answer


class Scanner(Protocol):
    name: str
    stages: tuple[str, ...]

    async def scan(self, text: str, ctx: ScanContext) -> list[Finding]: ...


@dataclass
class Verdict:
    decision: Decision = Decision.ALLOW
    findings: list[Finding] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)  # scanners that actually checked the text
    documents: list[dict] = field(default_factory=list)  # per-document scan outcome
    masked: dict[str, int] = field(default_factory=dict)  # private data hidden, by kind
    risk: dict | None = None  # the user's risk after this request (Day 7)


class Pipeline:
    def __init__(self, scanners: list[Scanner] | None = None):
        self.scanners = scanners or []

    async def check(self, text: str, ctx: ScanContext) -> Verdict:
        verdict = Verdict()
        for scanner in self.scanners:
            if ctx.stage not in getattr(scanner, "stages", ("input",)):
                continue
            if not getattr(scanner, "ready", True) and not getattr(scanner, "fail_closed", False):
                continue  # not running and allowed to be skipped (fail-open)
            findings = await scanner.scan(text, ctx)
            verdict.ran.append(scanner.name)
            verdict.findings.extend(findings)
            if any(f.severity == "high" for f in findings):
                verdict.decision = Decision.BLOCK
                break
        return verdict


def build_pipeline() -> Pipeline:
    from gateway.config import get_settings
    from gateway.scanners.canary import CanaryScanner
    from gateway.scanners.classifier import shared_classifier
    from gateway.scanners.rules import InjectionRules

    settings = get_settings()
    scanners: list = [InjectionRules()]  # cheap rules first: a rules block skips the model
    if settings.classifier_enabled:
        scanners.append(shared_classifier(settings))
    scanners.append(CanaryScanner())
    return Pipeline(scanners)
