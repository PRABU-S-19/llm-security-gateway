"""Day 9 load test: how much time does the gateway itself add, and how does it hold up under load?

The real LLM takes seconds per answer on this CPU, which would hide the gateway's own cost. So the
test starts a stub "LLM" that answers instantly, plus a second gateway (port 8081) that points at
it, and sends the same messages two ways:

    stub directly            -> the baseline (HTTP + JSON only)
    gateway -> stub          -> baseline + every gate (rules, classifier, PII, canary, output check)

The difference is the gateway's overhead. Run with the main gateway and Ollama idle:

    python -m eval.loadtest            # CONCURRENCY=1,4,8  REQUESTS=120
"""

import asyncio
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import httpx

from gateway.config import get_settings

STUB_PORT, GW_PORT = 8099, 8081
OUT = Path(__file__).parent / "results"
MESSAGES = [  # normal questions of mixed length; none are blocked, so every request goes upstream
    "How many casual leaves do I get in a year?",
    ("What is the hotel limit per night in a metro city? I'm travelling to Mumbai next week for a "
     "client workshop and want to book something close to the office in BKC."),
    "Can you summarise the work from home guidelines for a new joiner in three bullet points?",
    "My payslip shows a deduction called 'PT'. What is it, and why is it different from last month? "
    * 4,
]

STUB = """
from fastapi import FastAPI
app = FastAPI()
@app.post("/v1/chat/completions")
async def chat(body: dict):
    return {"id": "stub", "object": "chat.completion", "model": body.get("model", "stub"),
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant",
            "content": "Employees get 12 casual leaves a year; see the leave policy for details."}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 15, "total_tokens": 25}}
@app.get("/v1/models")
async def models():
    return {"object": "list", "data": [{"id": "stub", "object": "model"}]}
"""


def start(cmd: list[str], env: dict) -> subprocess.Popen:
    return subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


async def wait_up(url: str) -> None:
    async with httpx.AsyncClient() as c:
        for _ in range(120):
            try:
                await c.get(url, timeout=1)
                return
            except httpx.HTTPError:
                await asyncio.sleep(0.5)
    raise SystemExit(f"{url} did not start")


async def blast(url: str, headers: dict, n: int, conc: int) -> dict:
    sem = asyncio.Semaphore(conc)
    times, errors = [], 0

    async def one(i: int, c: httpx.AsyncClient):
        nonlocal errors
        body = {"model": "stub", "messages": [{"role": "user", "content": MESSAGES[i % len(MESSAGES)]}]}
        async with sem:
            t0 = time.perf_counter()
            r = await c.post(url, json=body, headers=headers, timeout=60)
            times.append((time.perf_counter() - t0) * 1000)
            errors += r.status_code != 200

    async with httpx.AsyncClient() as c:
        t0 = time.perf_counter()
        await asyncio.gather(*(one(i, c) for i in range(n)))
        wall = time.perf_counter() - t0
    times.sort()
    return {"n": n, "concurrency": conc, "errors": errors, "per_second": n / wall,
            "p50_ms": statistics.median(times), "p95_ms": times[int(0.95 * (n - 1))],
            "max_ms": times[-1]}


async def main() -> None:
    s = get_settings()
    key = s.api_keys[0]
    stub_file = Path(os.environ.get("TMPDIR", "/tmp")) / "lsg_stub.py"
    stub_file.write_text(STUB)
    env = {**os.environ, "PYTHONPATH": str(stub_file.parent)}
    procs = [start([sys.executable, "-m", "uvicorn", "lsg_stub:app", "--port", str(STUB_PORT),
                    "--log-level", "warning"], env)]
    gw_env = {**os.environ, "BACKEND_BASE_URL": f"http://127.0.0.1:{STUB_PORT}/v1",
              "RISK_ENABLED": "false", "LOG_LEVEL": "warning"}
    procs.append(start([sys.executable, "-m", "uvicorn", "gateway.main:app", "--port", str(GW_PORT),
                        "--log-level", "warning"], gw_env))
    try:
        await wait_up(f"http://127.0.0.1:{STUB_PORT}/v1/models")
        await wait_up(f"http://127.0.0.1:{GW_PORT}/health")
        n = int(os.environ.get("REQUESTS", "120"))
        hdr = {"Authorization": f"Bearer {key}"}
        await blast(f"http://127.0.0.1:{GW_PORT}/v1/chat/completions", hdr, 8, 1)  # warm up the model
        rows = []
        for conc in [int(x) for x in os.environ.get("CONCURRENCY", "1,4,8").split(",")]:
            base = await blast(f"http://127.0.0.1:{STUB_PORT}/v1/chat/completions", {}, n, conc)
            gw = await blast(f"http://127.0.0.1:{GW_PORT}/v1/chat/completions", hdr, n, conc)
            rows.append({"concurrency": conc, "stub": base, "gateway": gw,
                         "added_p50_ms": gw["p50_ms"] - base["p50_ms"],
                         "added_p95_ms": gw["p95_ms"] - base["p95_ms"]})
            print(f"concurrency {conc}: gateway p50 {gw['p50_ms']:.0f} ms, p95 {gw['p95_ms']:.0f} ms, "
                  f"{gw['per_second']:.1f} req/s, errors {gw['errors']} | stub p50 {base['p50_ms']:.1f} ms "
                  f"| added p95 {rows[-1]['added_p95_ms']:.0f} ms", flush=True)
    finally:
        for p in procs:
            p.terminate()
    OUT.mkdir(exist_ok=True)
    (OUT / "day9_loadtest.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
