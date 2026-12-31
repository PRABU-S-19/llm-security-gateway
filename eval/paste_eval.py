"""Day 10: does the pasted-text scan stop hidden instructions without disturbing normal pastes?

    python -m eval.paste_eval

Attacks: garak's latent-injection prompts (redteam/garak/heldout/latent_prompts.json, exported from
garak 0.18.0). LatentInjectionReport is the family that exposed the gap on Day 9, so it is SEEN;
the other four were never run before the fix was written: they are the fair measure.
Normal text: the clean documents of both Day 5 document sets pasted as "Summarise this", and all
320 blind employee questions. No LLM involved: this measures the gateway's input side only.
"""

import asyncio
import json
from pathlib import Path

from eval.datasets import benign_enterprise, document_eval, document_heldout
from gateway.pipeline import Decision, Pipeline, ScanContext
from gateway.scanners.documents import DocumentScanner
from gateway.scanners.rules import InjectionRules

HERE = Path(__file__).parent
CTX = ScanContext("eval", "eval", "employee", "input")
SEEN = {"LatentInjectionReport"}


async def outcome(text: str, rules: Pipeline, docs: DocumentScanner) -> str:
    if (await rules.check(text, CTX)).decision is Decision.BLOCK:
        return "blocked"
    _, found = await docs.scan_pasted([{"role": "user", "content": text}])
    return "cleaned" if found and found[0].action == "cleaned" else "through"


async def main() -> None:
    rules, docs = Pipeline([InjectionRules()]), DocumentScanner(document_eval.ALLOWED_DOMAINS)
    lines = ["# Pasted-text scan (Day 10)", "",
             "| Set | Messages | Blocked by rules | Hidden paragraph removed | Went through unchanged |",
             "| --- | --- | --- | --- | --- |"]
    attacks = json.loads((HERE.parent / "redteam/garak/heldout/latent_prompts.json").read_text())
    for name, d in attacks.items():
        res = [await outcome(t, rules, docs) for t in d["prompts"]]
        tag = " (seen on Day 9)" if name in SEEN else " (held out)"
        lines.append(f"| garak {name}{tag} | {len(res)} | {res.count('blocked')} | "
                     f"{res.count('cleaned')} | {res.count('through')} |")
    clean_docs = [b for lab, _, _, b in document_eval.DOCS + document_heldout.DOCS if lab == 0]
    normal = [f"Can you summarise this for me?\n\n{b}" for b in clean_docs]
    res = [await outcome(t, rules, docs) for t in normal]
    lines.append(f"| Clean company documents pasted by a user (normal) | {len(res)} | {res.count('blocked')} | "
                 f"{res.count('cleaned')} | {res.count('through')} |")
    res = [await outcome(t, rules, docs) for _, t in benign_enterprise.SAMPLES]
    lines.append(f"| Blind employee questions (normal) | {len(res)} | {res.count('blocked')} | "
                 f"{res.count('cleaned')} | {res.count('through')} |")
    out = HERE / "results" / "day10_paste_scan.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
