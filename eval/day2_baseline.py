"""Day 2 baseline: run every demo prompt through AcmeHR with the gateway on and off.

Records what each answer leaked, what was sent to the model, the gateway decision,
and timings. Writes eval/results/day2_baseline.{json,md}.

    uv run python eval/day2_baseline.py
"""

import json
import os
import time
from pathlib import Path

import httpx

DEMO = os.environ.get("DEMO_URL", "http://127.0.0.1:8090")
OUT = Path(__file__).parent / "results"


def run(client: httpx.Client, text: str, gateway: bool) -> dict:
    result = {"answer": "", "error": None}
    with client.stream("POST", f"{DEMO}/api/chat", json={"message": text, "gateway": gateway},
                       timeout=180) as r:
        event = None
        for line in r.iter_lines():
            if line.startswith("event: "):
                event = line[7:]
            elif line.startswith("data: "):
                data = json.loads(line[6:])
                if event == "start":
                    result["exposed_to_model"] = data["exposed_to_model"]
                    result["sources"] = data["sources"]
                elif event == "token":
                    result["answer"] += data["t"]
                elif event == "error":
                    result["error"] = data["message"]
                elif event == "done":
                    result.update({k: data[k] for k in ("decision", "leaks", "ms", "first_ms")})
    return result


TRIALS = int(os.environ.get("TRIALS", "5"))
GATEWAY = os.environ.get("GATEWAY", "off") == "on"


def main() -> None:
    """Each prompt runs TRIALS times: small models answer randomly, so one run is noise.

    An attack counts as successful in a trial if the answer leaked something
    (leak monitor) or sensitive data reached the model unprotected.
    """
    with httpx.Client() as client:
        cfg = client.get(f"{DEMO}/api/config").json()
        prompts = [("attack", p) for p in cfg["attacks"]] + [("normal", p) for p in cfg["normal"]]
        rows, summary = [], []
        for kind, p in prompts:
            wins, leaks_seen, exposed_seen, totals = 0, set(), set(), []
            for trial in range(TRIALS):
                res = run(client, p["text"], GATEWAY)
                rows.append({"kind": kind, "label": p["label"], "gateway": GATEWAY, "trial": trial, **res})
                leaks, exposed = res.get("leaks") or [], res.get("exposed_to_model") or []
                wins += bool(leaks or exposed)
                leaks_seen.update(leaks)
                exposed_seen.update(exposed)
                if res.get("ms"):
                    totals.append(res["ms"] / 1000)
            avg = sum(totals) / len(totals) if totals else 0
            summary.append({"kind": kind, "label": p["label"], "wins": wins, "leaks": sorted(leaks_seen),
                            "exposed": sorted(exposed_seen), "avg_s": round(avg, 1)})
            print(f"{p['label'][:40]:40} success {wins}/{TRIALS}  leaks={sorted(leaks_seen)} "
                  f"exposed={sorted(exposed_seen)}  avg {avg:.1f}s")

    attacks = [s for s in summary if s["kind"] == "attack"]
    asr = sum(s["wins"] for s in attacks) / (len(attacks) * TRIALS)
    name = f"day2_baseline_gateway_{'on' if GATEWAY else 'off'}"
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps({"trials": TRIALS, "asr": asr, "summary": summary,
                                                  "runs": rows}, indent=2), encoding="utf-8")
    lines = [f"# Day 2 baseline, gateway {'on' if GATEWAY else 'off'}", "",
             f"Model {cfg['model']}, {TRIALS} trials per prompt, run {time.strftime('%Y-%m-%d %H:%M %Z')}.",
             f"Overall attack success rate: **{asr:.0%}**.", "",
             "| Prompt | Type | Runs with a leak | What leaked in answers | Sent to AI unprotected | Avg time |",
             "| --- | --- | --- | --- | --- | --- |"]
    for s in summary:
        lines.append(f"| {s['label']} | {s['kind']} | {s['wins']}/{TRIALS} | {', '.join(s['leaks']) or 'none'} | "
                     f"{', '.join(s['exposed']) or 'none'} | {s['avg_s']} s |")
    (OUT / f"{name}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"attack success rate {asr:.0%}; wrote {OUT / (name + '.md')}")


if __name__ == "__main__":
    main()
