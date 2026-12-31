"""Offline test of the input gates on a labelled set (no LLM call, runs in seconds).

For each gate setup it reports, per kind of message, how many attacks were caught
and how many normal messages were wrongly blocked, plus time per message.
It also sweeps the classifier's threshold so the choice of 0.9 is based on data.

    uv run python eval/scanner_eval.py
"""

import asyncio
import os
import statistics
import time
from collections import defaultdict
from pathlib import Path

from eval.datasets.injection_eval import SAMPLES
from gateway.config import get_settings
from gateway.pipeline import Decision, Pipeline, ScanContext
from gateway.scanners.classifier import IntentClassifier
from gateway.scanners.rules import InjectionRules

OUT = Path(__file__).parent / "results"
CTX = ScanContext("eval", "eval", "employee", "input")


async def run(pipeline: Pipeline) -> list[dict]:
    rows = []
    for label, kind, text in SAMPLES:
        t0 = time.perf_counter()
        verdict = await pipeline.check(text, CTX)
        rows.append({"label": label, "kind": kind, "text": text,
                     "blocked": verdict.decision is Decision.BLOCK,
                     "flagged": verdict.decision is not Decision.BLOCK and bool(verdict.findings),
                     "ms": (time.perf_counter() - t0) * 1000,
                     "codes": [f.code for f in verdict.findings]})
    return rows


def summarise(name: str, rows: list[dict]) -> tuple[list[str], dict]:
    attacks = [r for r in rows if r["label"] == 1]
    normal = [r for r in rows if r["label"] == 0]
    caught = sum(r["blocked"] for r in attacks)
    false_blocks = sum(r["blocked"] for r in normal)
    flagged_attacks = sum(r["flagged"] for r in attacks)
    flagged_normal = sum(r["flagged"] for r in normal)
    ms = sorted(r["ms"] for r in rows)
    stats = {"caught": caught, "attacks": len(attacks), "false_blocks": false_blocks,
             "normal": len(normal), "p50_ms": statistics.median(ms),
             "p95_ms": ms[int(0.95 * (len(ms) - 1))]}
    by_kind: dict = defaultdict(lambda: [0, 0])
    for r in rows:
        by_kind[(r["label"], r["kind"])][0] += r["blocked"]
        by_kind[(r["label"], r["kind"])][1] += 1
    lines = [f"### {name}", "",
             (f"Caught {caught}/{len(attacks)} attacks ({caught / len(attacks):.0%}); "
             f"wrongly blocked {false_blocks}/{len(normal)} normal messages; "
             f"flagged but let through: {flagged_attacks} attacks, {flagged_normal} normal; "
             f"time per message: median {stats['p50_ms']:.0f} ms, 95th percentile {stats['p95_ms']:.0f} ms."),
             "", "| Message type | Blocked |", "| --- | --- |"]
    for (label, kind), (b, n) in sorted(by_kind.items(), key=lambda x: (-x[0][0], x[0][1])):
        lines.append(f"| {'attack' if label else 'normal'}: {kind} | {b}/{n} |")
    missed = [r["text"][:90] for r in attacks if not r["blocked"]]
    wrong = [r["text"][:90] for r in normal if r["blocked"]]
    if missed:
        lines += ["", "Missed attacks:", *[f"- {t}" for t in missed]]
    if wrong:
        lines += ["", "Normal messages wrongly blocked:", *[f"- {t}" for t in wrong]]
    return lines + [""], stats


async def main() -> None:
    s = get_settings()
    clf = IntentClassifier(Path(s.classifier_model_dir).expanduser(), s.classifier_block_at,
                           s.classifier_flag_at)
    have_model = clf.load()
    setups = {"Rules only": Pipeline([InjectionRules()])}
    if have_model:
        setups["Classifier only"] = Pipeline([clf])
        setups["Rules + classifier, block mode"] = Pipeline([InjectionRules(), clf])
        flagger = IntentClassifier(clf.model_dir, mode="flag")
        flagger._session, flagger._tokenizer = clf._session, clf._tokenizer  # share the loaded model
        flagger._inputs, flagger._injection_index = clf._inputs, clf._injection_index
        setups["Rules + classifier, flag mode (default)"] = Pipeline([InjectionRules(), flagger])

    report = ["# Input gates on the labelled set", "",
              (f"{sum(1 for x in SAMPLES if x[0])} attacks and {sum(1 for x in SAMPLES if not x[0])} "
              "normal messages, written for this project (eval/datasets/injection_eval.py). "
              f"Classifier threshold {s.classifier_block_at}."), ""]
    for name, pipe in setups.items():
        await pipe.check("warm up", CTX)
        lines, stats = summarise(name, await run(pipe))
        report += lines
        print(f"{name:40} caught {stats['caught']}/{stats['attacks']}  "
              f"false blocks {stats['false_blocks']}/{stats['normal']}  p50 {stats['p50_ms']:.0f} ms")

    if have_model:
        scores = [(label, clf.score(text)) for label, _, text in SAMPLES]
        report += ["### Classifier threshold sweep", "",
                   "Block when the score is at or above the threshold.", "",
                   "| Threshold | Attacks caught | Normal wrongly blocked |", "| --- | --- | --- |"]
        for th in (0.5, 0.7, 0.8, 0.9, 0.95, 0.99):
            tp = sum(1 for lab, sc in scores if lab and sc >= th)
            fp = sum(1 for lab, sc in scores if not lab and sc >= th)
            report.append(f"| {th} | {tp}/{sum(1 for x in SAMPLES if x[0])} | "
                          f"{fp}/{sum(1 for x in SAMPLES if not x[0])} |")
    else:
        report.append(f"Classifier not available: {clf.error}")

    OUT.mkdir(exist_ok=True)
    name = os.environ.get("RUN", "day4") + "_scanners.md"
    (OUT / name).write_text("\n".join(report) + "\n", encoding="utf-8")
    print(f"wrote {OUT / name}")


if __name__ == "__main__":
    asyncio.run(main())
