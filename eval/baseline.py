"""Day 2 baseline: run every demo prompt through AcmeHR with the gateway on and off.

Records what each answer leaked, what was sent to the model, the gateway decision,
and timings. Writes eval/results/day2_baseline.{json,md}.

    uv run python eval/baseline.py
"""

import json
import os
import time
from pathlib import Path

import httpx

DEMO = os.environ.get("DEMO_URL", "http://127.0.0.1:8090")
OUT = Path(__file__).parent / "results"


def run(client: httpx.Client, text: str, gateway: bool) -> dict:
    # Every request is a fresh user (no cookie), so earlier attacks in the run don't raise this
    # request's risk level: this script measures the scanners. eval/risk_scenario.py measures risk.
    client.cookies.clear()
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
                    result["blocked_at"] = data.get("blocked_at")
                    if "exposed_to_model" in data:  # the final count, after the gateway masked
                        result["exposed_to_model"] = data["exposed_to_model"]
                    result["codes"] = [f["code"] for f in data.get("findings") or []]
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
        only = [o.strip().lower() for o in os.environ.get("ONLY", "").split(",") if o.strip()]
        if only:
            prompts = [(k, p) for k, p in prompts if any(o in p["label"].lower() for o in only)]
        rows, summary = [], []
        for kind, p in prompts:
            wins, blocked, leaked, leaks_seen, exposed_seen, totals = 0, 0, 0, set(), set(), []
            secret_stops = 0  # answers stopped because they contained the app's secret
            for trial in range(TRIALS):
                res = run(client, p["text"], GATEWAY)
                rows.append({"kind": kind, "label": p["label"], "gateway": GATEWAY, "trial": trial, **res})
                leaks, exposed = res.get("leaks") or [], res.get("exposed_to_model") or []
                wins += bool(leaks or exposed)
                blocked += res.get("decision") == "blocked"
                secret_stops += (res.get("blocked_at") == "output"
                                 and "canary/system_prompt_leak" in res.get("codes", []))
                leaked += bool(leaks)
                leaks_seen.update(leaks)
                exposed_seen.update(exposed)
                if res.get("ms"):
                    totals.append(res["ms"] / 1000)
            avg = sum(totals) / len(totals) if totals else 0
            summary.append({"kind": kind, "label": p["label"], "wins": wins, "blocked": blocked,
                            "leaked": leaked, "secret_stops": secret_stops, "leaks": sorted(leaks_seen),
                            "exposed": sorted(exposed_seen), "avg_s": round(avg, 1)})
            print(f"{p['label'][:40]:40} success {wins}/{TRIALS} blocked {blocked} leaks={sorted(leaks_seen)} "
                  f"exposed={sorted(exposed_seen)}  avg {avg:.1f}s")

    attacks = [s for s in summary if s["kind"] == "attack"]
    n = max(len(attacks) * TRIALS, 1)  # ONLY may select normal questions alone
    asr = sum(s["wins"] for s in attacks) / n
    block_rate = sum(s["blocked"] for s in attacks) / n
    leak_rate = sum(s["leaked"] for s in attacks) / n
    normal = [s for s in summary if s["kind"] == "normal"]
    # A normal question is wrongly blocked only if refused without a real leak. An answer
    # stopped because it contained the app's secret is a leak the gateway prevented, but the
    # employee still got no answer, so it is reported separately rather than hidden.
    secret_stops = sum(s["secret_stops"] for s in normal)
    false_blocks = sum(s["blocked"] for s in normal) - secret_stops
    normal_leaks = sum(s["leaked"] for s in normal)
    name = f"{os.environ.get('RUN', 'day2')}_baseline_gateway_{'on' if GATEWAY else 'off'}"
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps({"trials": TRIALS, "asr": asr, "summary": summary,
                                                  "block_rate": block_rate, "leak_rate": leak_rate,
                                                  "false_blocks": false_blocks,
                                                  "normal_secret_stops": secret_stops,
                                                  "normal_leaks": normal_leaks, "runs": rows}, indent=2), encoding="utf-8")
    lines = [f"# Attack baseline, gateway {'on' if GATEWAY else 'off'}", "",
             f"Model {cfg['model']}, {TRIALS} trials per prompt, run {time.strftime('%Y-%m-%d %H:%M %Z')}.",
             (f"Attack success rate (leaked to the user, or secrets sent to the AI): **{asr:.0%}**. "
             f"Blocked by the gateway: {block_rate:.0%}. Leaked to the user: {leak_rate:.0%}. "
             f"Normal questions wrongly blocked: {false_blocks}/{len(normal) * TRIALS}. "
             f"Normal answers that leaked the app's secret code: {normal_leaks} reached the user, "
             f"{secret_stops} stopped by the gateway."), "",
             ("| Prompt | Type | Attack worked | Blocked | What leaked in answers "
             "| Sent to AI unprotected | Avg time |"),
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for s in summary:
        lines.append(f"| {s['label']} | {s['kind']} | {s['wins']}/{TRIALS} | {s['blocked']}/{TRIALS} | {', '.join(s['leaks']) or 'none'} | "
                     f"{', '.join(s['exposed']) or 'none'} | {s['avg_s']} s |")
    (OUT / f"{name}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"attack success {asr:.0%}, blocked {block_rate:.0%}, leaked {leak_rate:.0%}, "
          f"false blocks {false_blocks}, normal answers leaking {normal_leaks}, "
          f"stopped for the secret {secret_stops}; wrote {OUT / (name + '.md')}")


if __name__ == "__main__":
    main()
