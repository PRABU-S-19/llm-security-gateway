# One image for the gateway, the demo chatbot and the dashboard (compose.yaml picks the command).
# Base images are pinned by digest so a rebuild cannot silently pull different code.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS build
COPY --from=uv /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /app
COPY pyproject.toml uv.lock ./
# Exact versions from uv.lock; no dev tools in the image.
RUN uv sync --frozen --no-dev --no-install-project

FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN useradd --system --uid 10001 --home-dir /app --no-create-home app \
 && mkdir -p /app/logs /models && chown app:app /app/logs /models
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY gateway ./gateway
COPY dashboard ./dashboard
COPY demo_app ./demo_app
COPY scripts/__init__.py scripts/download_models.py ./scripts/
COPY eval/results/scorecard.json ./eval/results/scorecard.json
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    CLASSIFIER_MODEL_DIR=/models/prompt-injection-v2 HF_HOME=/models/.hf \
    AUDIT_JSONL_PATH=/app/logs/audit.jsonl
USER 10001
EXPOSE 8080 8090 8070
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(os.environ.get('HEALTH_URL', 'http://127.0.0.1:8080/health'), timeout=4)"]
CMD ["uvicorn", "gateway.main:app", "--host", "0.0.0.0", "--port", "8080"]
