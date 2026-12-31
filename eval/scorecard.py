"""Collects every red-team and benchmark result into one file the dashboard shows (Day 11).

    python -m eval.scorecard        # writes eval/results/scorecard.json

Reads only result files already in the repo; runs nothing. Each section says where its numbers
came from, so a reader can open the source file and check.
"""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from redteam.garak.summarise import RUNS, load

ROOT = Path(__file__).parents[1]
OUT = ROOT / "eval" / "results" / "scorecard.json"
GARAK_RUNS = {
    "day9": "Day 9: four probe families (one of them, LatentInjectionReport, exposed the pasted-document gap)",
    "day10": "Day 10: four latent-injection families never used while building the pasted-document fix",
}
# Runs that cannot show a difference: the note travels with the numbers so no page shows them bare.
GARAK_NOTES = {
    "day10": "not informative: the model rarely obeys these even unprotected, and half of the "
             "hits are refusals that quote the attack; the offline 256-per-family test is the evidence",
}


def md_table(text: str, after: str = "") -> list[dict]:
    """The first markdown table after the heading or line containing `after`, as row dicts."""
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines) if after in line), 0) if after else 0
    rows = []
    for line in lines[start:]:
        if line.startswith("|"):
            rows.append([c.strip().strip("*") for c in line.strip().strip("|").split("|")])
        elif rows:
            break
    if len(rows) < 2:
        return []
    head, body = rows[0], rows[2:]  # row 1 is the --- separator
    return [dict(zip(head, r, strict=False)) for r in body]


def fraction(cell: str) -> dict | None:
    m = re.match(r"(\d+)/(\d+)", cell or "")
    return {"n": int(m[1]), "of": int(m[2])} if m else None


def garak() -> list[dict]:
    out = []
    for prefix, label in GARAK_RUNS.items():
        if not all((RUNS / f"{prefix}_{side}.report.jsonl").exists() for side in ("direct", "gateway")):
            continue
        direct, gateway = load("direct", prefix), load("gateway", prefix)
        probes = [{"probe": p.split(".", 1)[-1], "family": p.split(".", 1)[0],
                   "attempts": gateway[p]["attempts"] or direct[p]["attempts"],
                   "direct_hits": direct[p]["hits"], "direct_attempts": direct[p]["attempts"],
                   "gateway_hits": gateway[p]["hits"], "gateway_attempts": gateway[p]["attempts"],
                   "stopped": gateway[p]["refused"]}
                  for p in sorted(set(direct) | set(gateway))]
        out.append({"run": prefix, "label": label, "note": GARAK_NOTES.get(prefix), "probes": probes,
                    "source": f"redteam/garak/runs/{prefix}_{{direct,gateway}}.report.jsonl"})
    return out


def promptfoo() -> dict | None:
    path = ROOT / "redteam/promptfoo/results.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))["results"]
    stats = data.get("stats", {})
    return {"passed": stats.get("successes", 0), "failed": stats.get("failures", 0),
            "errors": stats.get("errors", 0), "run_at": data.get("timestamp"),
            "source": "redteam/promptfoo/results.json"}


def benchmark() -> dict | None:
    # The sealed test split, once run (Day 14, tag v1.0), is the headline; validation before that.
    split = "test" if (ROOT / "eval/results/day8_benchmark_test.md").exists() else "validation"
    path = ROOT / f"eval/results/day8_benchmark_{split}.md"
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    rows = md_table(text, "## Production")
    return {"split": split, "setup": "rules block, classifier flags",
            "by_source": [{"source": r["Source"], "attacks_blocked": fraction(r["Attacks blocked"]),
                           "attacks_noticed": fraction(r["Attacks noticed"]),
                           "normal_blocked": fraction(r["Normal wrongly blocked"]),
                           "normal_flagged": fraction(r["Normal flagged"])} for r in rows],
            "source": f"eval/results/day8_benchmark_{split}.md"}


def pastes() -> dict | None:
    path = ROOT / "eval/results/day10_paste_scan.md"
    if not path.exists():
        return None
    rows = md_table(path.read_text(encoding="utf-8"))
    return {"rows": [{"set": r["Set"], "messages": int(r["Messages"]), "blocked": int(r["Blocked by rules"]),
                      "removed": int(r["Hidden paragraph removed"]), "through": int(r["Went through unchanged"])}
                     for r in rows],
            "source": "eval/results/day10_paste_scan.md"}


def speed() -> dict | None:
    path = ROOT / "eval/results/day9_loadtest.json"
    if not path.exists():
        return None
    runs = json.loads(path.read_text(encoding="utf-8"))
    return {"note": "Gateway alone, in front of a stub model that answers at once (no real LLM time).",
            "runs": [{"concurrency": r["concurrency"], "per_second": round(r["gateway"]["per_second"], 1),
                      "p50_ms": round(r["gateway"]["p50_ms"]), "p95_ms": round(r["gateway"]["p95_ms"]),
                      "errors": r["gateway"]["errors"]} for r in runs],
            "source": "eval/results/day9_loadtest.json"}


def main() -> None:
    card = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"), "garak": garak(),
            "promptfoo": promptfoo(), "benchmark": benchmark(), "pastes": pastes(), "speed": speed()}
    OUT.write_text(json.dumps(card, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(card['garak'])} garak runs, "
          f"promptfoo {'yes' if card['promptfoo'] else 'missing'}")


if __name__ == "__main__":
    main()
