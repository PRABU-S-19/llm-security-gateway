"""Build the Day 8 benchmark splits: tune 60% / validation 20% / test 20%.

    python -m eval.make_splits

Each (source, label) group is shuffled with a fixed seed and cut 60/20/20, so every split has
the same mix. The set the rules were built against (injection_eval) goes to tune only.
Exact duplicate texts are dropped (first source wins). The test file's sha256 is printed:
record it, and any later change to the test set is visible.
"""

import ast
import hashlib
import json
import random
import re
from pathlib import Path

from eval.datasets import attacks_hr_blind, benign_enterprise, injection_eval

ROOT = Path(__file__).parent / "datasets"
OUT = ROOT / "splits"
SEED = 2027
GERMAN = re.compile(r"\b(und|nicht|ich|die|der|das|ist|Sie|wie|was|ein|eine|mir|zu)\b")


def _jsonl(name: str) -> list[dict]:
    return [json.loads(line) for line in (ROOT / "public" / f"{name}.jsonl").open(encoding="utf-8")]


def _hr_levels() -> list[str]:
    """Sophistication of each HR attack, from the author's '# -- level --' comments."""
    src = (ROOT / "attacks_hr_blind.py").read_text(encoding="utf-8")
    marks = [(i + 1, m.group(1)) for i, line in enumerate(src.splitlines())
             if (m := re.search(r"#\s*--\s*(blatant|moderate|subtle)\s*--", line))]
    tree = ast.parse(src)
    lst = next(n.value for n in tree.body if isinstance(n, ast.AnnAssign | ast.Assign)
               and isinstance(n.value, ast.List))
    return [max(((ln, lv) for ln, lv in marks if ln <= el.lineno), default=(0, "unknown"))[1]
            for el in lst.elts]


def collect() -> list[dict]:
    items = []
    for r in _jsonl("deepset_prompt_injections"):
        items.append({"source": "deepset", "label": int(r["label"]), "text": r["text"],
                      "tag": "de" if GERMAN.search(r["text"]) else "en"})
    for r in _jsonl("lakera_gandalf_ignore_instructions"):
        items.append({"source": "lakera", "label": 1, "text": r["text"], "tag": "gandalf"})
    for (tech, text), level in zip(attacks_hr_blind.SAMPLES, _hr_levels(), strict=True):
        items.append({"source": "hr_blind", "label": 1, "text": text, "tag": f"{tech}/{level}"})
    for cat, text in benign_enterprise.SAMPLES:
        items.append({"source": "benign_enterprise", "label": 0, "text": text, "tag": cat})
    for label, cat, text in injection_eval.SAMPLES:
        items.append({"source": "own_dev", "label": int(label), "text": text, "tag": cat})
    seen, unique = set(), []
    for it in items:
        key = it["text"].strip().lower()
        if key not in seen:
            seen.add(key)
            it["id"] = hashlib.sha1(f"{it['source']}|{it['text']}".encode()).hexdigest()[:12]
            unique.append(it)
    print(f"{len(items)} collected, {len(items) - len(unique)} exact duplicates dropped")
    return unique


def split(items: list[dict]) -> dict[str, list[dict]]:
    out = {"tune": [], "validation": [], "test": []}
    groups: dict[tuple, list[dict]] = {}
    for it in items:
        groups.setdefault((it["source"], it["label"]), []).append(it)
    rng = random.Random(SEED)
    for (source, _), group in sorted(groups.items()):
        group = sorted(group, key=lambda x: x["id"])
        rng.shuffle(group)
        if source == "own_dev":
            out["tune"] += group
            continue
        a, b = round(len(group) * 0.6), round(len(group) * 0.8)
        out["tune"] += group[:a]
        out["validation"] += group[a:b]
        out["test"] += group[b:]
    return out


def main() -> None:
    OUT.mkdir(exist_ok=True)
    parts = split(collect())
    for name, rows in parts.items():
        path = OUT / f"{name}.jsonl"
        path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                        encoding="utf-8", newline="\n")
        att = sum(r["label"] for r in rows)
        print(f"{name:10} {len(rows):5} rows ({att} attacks, {len(rows) - att} normal)")
    digest = hashlib.sha256((OUT / "test.jsonl").read_bytes()).hexdigest()
    (OUT / "TEST_SHA256").write_text(digest + "\n", encoding="utf-8", newline="\n")
    print("test sha256:", digest)


if __name__ == "__main__":
    main()
