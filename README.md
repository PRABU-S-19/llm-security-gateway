# LLM Security Gateway

OpenAI-compatible security gateway for enterprise LLM chatbots. Apps point their
OpenAI SDK `base_url` at the gateway; it authenticates the app, screens prompts and
responses, and forwards to any OpenAI-compatible backend (Ollama by default).

**Status: Day 1 of 14.** Pass-through with auth, request ids, body-size limit,
streaming, and the scanner interface. No security scanners are active yet.

## Run locally (WSL2 Ubuntu)

Prerequisites (installed once): Redis, Postgres, Ollama with `llama3.2:1b`, and
[uv](https://docs.astral.sh/uv/).

```bash
cd /mnt/d/Pro/llm-security-gateway
export UV_PROJECT_ENVIRONMENT=$HOME/.venvs/lsg   # keep the venv on the Linux disk
cp .env.example .env                              # then set GATEWAY_API_KEYS
uv sync
uv run uvicorn gateway.main:app --host 127.0.0.1 --port 8080
```

In a second terminal:

```bash
uv run pytest -q                    # unit tests (no LLM needed)
uv run python scripts/smoke_test.py # real call through the gateway to Ollama
```

## Endpoints

| Method | Path | Auth |
| --- | --- | --- |
| POST | `/v1/chat/completions` (streaming supported) | `Authorization: Bearer <gateway key>` |
| GET | `/v1/models` | Gateway key |
| GET | `/health` | None |

Headers read: `X-User-Id`, `X-User-Role` (trusted only because the caller holds a
gateway key; the browser must never call the gateway directly).
Headers added: `X-Gateway-Request-Id`, `X-Gateway-Decision`.

## First measurements (ThinkPad L380, i5-8250U, no GPU, llama3.2:1b)

| Call | Time |
| --- | --- |
| Streaming, first token | 0.2 s |
| Streaming, 60-token answer | 3.2 s |
| Non-streaming, cold model load | 11.9 s |
