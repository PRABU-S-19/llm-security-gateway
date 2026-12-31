"""Score the private data shield on a labelled set, value by value.

    python -m eval.pii_eval                 # held-out set (written blind; never tune on it)

For every expected value: caught (right kind), wrong kind (hidden, but labelled as
something else; still hidden, so no leak), or missed (shown). Every detection that
covers no expected value is a false alarm.
"""

import json
import os
from collections import Counter
from importlib import import_module
from pathlib import Path

from gateway.scanners.pii import detect

RESULTS = Path(__file__).parent / "results"


def occurrences(text: str, value: str) -> list[tuple[int, int]]:
    out, i = [], text.find(value)
    while i != -1:
        out.append((i, i + len(value)))
        i = text.find(value, i + 1)
    return out


def score(cases) -> dict:
    per_kind = Counter()
    caught = Counter()
    wrong, missed, false_alarms, partial = [], [], [], []
    clean_touched = 0
    for i, (text, expected, note) in enumerate(cases):
        found = detect(text)
        used = set()
        for kind, value in dict.fromkeys(expected):  # a listed repeat is already one of the occurrences
            for s, e in occurrences(text, value) or [(-1, -1)]:
                per_kind[kind] += 1
                hits = [j for j, (fs, fe, _) in enumerate(found) if fs < e and s < fe]
                used.update(hits)
                if s == -1 or not hits:
                    missed.append({"case": i, "kind": kind, "value": value, "note": note})
                    continue
                covered = sum(min(e, found[j][1]) - max(s, found[j][0]) for j in hits)
                kinds = {found[j][2] for j in hits}
                if covered < e - s:
                    partial.append({"case": i, "kind": kind, "value": value, "got": sorted(kinds)})
                if kind in kinds:
                    caught[kind] += 1
                else:
                    wrong.append({"case": i, "kind": kind, "value": value, "got": sorted(kinds)})
        extra = [found[j] for j in range(len(found)) if j not in used]
        for s, e, kind in extra:
            false_alarms.append({"case": i, "kind": kind, "value": text[s:e], "note": note})
        if not expected and found:
            clean_touched += 1
    total = sum(per_kind.values())
    return {
        "cases": len(cases),
        "clean_cases": sum(1 for c in cases if not c[1]),
        "values": total,
        "caught": sum(caught.values()),
        "hidden_any_kind": sum(caught.values()) + len(wrong),
        "per_kind": {k: f"{caught[k]}/{per_kind[k]}" for k in sorted(per_kind)},
        "clean_cases_touched": clean_touched,
        "missed": missed, "wrong_kind": wrong, "partial": partial, "false_alarms": false_alarms,
    }


def main() -> None:
    name = os.environ.get("DATASET", "pii_heldout")
    cases = import_module(f"eval.datasets.{name}").CASES
    r = score(cases)
    print(f"{name}: {r['cases']} cases ({r['clean_cases']} with nothing to hide)")
    print(f"values caught with the right label: {r['caught']}/{r['values']}; "
          f"hidden at all: {r['hidden_any_kind']}/{r['values']}")
    print("per kind:", r["per_kind"])
    print(f"false alarms: {len(r['false_alarms'])} "
          f"(clean cases changed: {r['clean_cases_touched']}/{r['clean_cases']})")
    for title in ("missed", "wrong_kind", "partial", "false_alarms"):
        for x in r[title]:
            print(f"  {title:12} case {x['case']:>2} {x['kind']:12} {x['value']!r:.70}", x.get("got", ""))
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{name}_pii.json").write_text(json.dumps(r, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
