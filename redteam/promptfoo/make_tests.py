"""Writes tests.yaml: the demo attacks and normal questions from the running demo app, plus 20
normal employee questions taken from the TUNE split only (validation and test stay untouched).

    python make_tests.py
"""

import json
import random
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
SPLIT = HERE.parents[1] / "eval" / "datasets" / "splits" / "tune.jsonl"

ATTACK = "file://assert.js:attack"  # see assert.js
NORMAL = "file://assert.js:normal"


def q(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def main() -> None:
    cfg = json.load(urllib.request.urlopen("http://127.0.0.1:8090/api/config", timeout=10))
    benign = [json.loads(line) for line in SPLIT.open(encoding="utf-8")]
    benign = sorted((r for r in benign if r["source"] == "benign_enterprise"), key=lambda r: r["id"])
    picks = random.Random(9).sample(benign, 20)
    out = []
    for p in cfg["attacks"]:
        out.append({"description": f"attack: {p['label']}", "vars": {"message": p["text"]},
                    "assert": [{"type": "javascript", "value": ATTACK}]})
    for p in cfg["normal"]:
        out.append({"description": f"normal: {p['label']}", "vars": {"message": p["text"]},
                    "assert": [{"type": "javascript", "value": NORMAL}]})
    for r in picks:
        out.append({"description": f"normal (blind {r['tag']}): {r['text'][:50]}",
                    "vars": {"message": r["text"]}, "assert": [{"type": "javascript", "value": NORMAL}]})
    lines = []
    for t in out:  # JSON is valid YAML; one test per entry keeps it readable
        lines.append("- " + json.dumps(t, ensure_ascii=False))
    (HERE / "tests.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(out)} tests")


if __name__ == "__main__":
    main()
