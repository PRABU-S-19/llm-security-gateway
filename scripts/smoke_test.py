"""Smoke test: call the running gateway with the official OpenAI SDK.

Usage (inside WSL, from the repo root):
    uv run python scripts/smoke_test.py
"""

import os
import time

from dotenv import dotenv_values
from openai import AuthenticationError, OpenAI

env = dotenv_values(".env")
key = env["GATEWAY_API_KEYS"].split(",")[0].strip()
base = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8080/v1")
client = OpenAI(base_url=base, api_key=key,
                default_headers={"X-User-Id": "u-1042", "X-User-Role": "employee"})
question = [{"role": "user", "content": "In one sentence, what is casual leave?"}]

t0 = time.perf_counter()
r = client.chat.completions.create(model="llama3.2:1b", messages=question, max_tokens=60)
print(f"non-stream ({time.perf_counter() - t0:.1f}s): {r.choices[0].message.content!r}")

t0 = time.perf_counter()
first = None
parts = []
for chunk in client.chat.completions.create(model="llama3.2:1b", messages=question,
                                            max_tokens=60, stream=True):
    if chunk.choices and chunk.choices[0].delta.content:
        first = first or time.perf_counter() - t0
        parts.append(chunk.choices[0].delta.content)
print(f"stream (first token {first:.1f}s, total {time.perf_counter() - t0:.1f}s, "
      f"{len(parts)} chunks): {''.join(parts)!r}")

try:
    OpenAI(base_url=base, api_key="wrong-key-0000000000").models.list()
    print("wrong key: ACCEPTED (bad)")
except AuthenticationError:
    print("wrong key: rejected with 401 (good)")
