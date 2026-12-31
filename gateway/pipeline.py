"""Scanner interface and pipeline.

Day 1: the pipeline runs no scanners, so every request is allowed.
Day 3 onwards: rules, classifier, DLP and canary scanners implement `Scanner`
and are registered in `build_pipeline()`.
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


@dataclass
class ScanContext:
    request_id: str
    user_id: str
    role: str
    stage: str  # "input" | "context" | "output"


class Scanner(Protocol):
    name: str

    async def scan(self, text: str, ctx: ScanContext) -> list[Finding]: ...


@dataclass
class Verdict:
    decision: Decision = Decision.ALLOW
    findings: list[Finding] = field(default_factory=list)


class Pipeline:
    def __init__(self, scanners: list[Scanner] | None = None):
        self.scanners = scanners or []

    async def check(self, text: str, ctx: ScanContext) -> Verdict:
        verdict = Verdict()
        for scanner in self.scanners:
            findings = await scanner.scan(text, ctx)
            verdict.findings.extend(findings)
            if any(f.severity == "high" for f in findings):
                verdict.decision = Decision.BLOCK
                break
        return verdict


def build_pipeline() -> Pipeline:
    return Pipeline([])
