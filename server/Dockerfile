# Build context is the repo root (see docker-compose.yml) so the workspace
# uv.lock is available for a reproducible, frozen install.
FROM python:3.13-slim AS builder
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# Copy the workspace manifests + lockfile, then install only the server package
# and its locked dependencies (no project code yet, for better layer caching).
COPY pyproject.toml uv.lock ./
COPY server/pyproject.toml server/pyproject.toml
COPY simulator/pyproject.toml simulator/pyproject.toml
COPY firmware/pyproject.toml firmware/pyproject.toml
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project --package earthsync-server

COPY server/src server/src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package earthsync-server

FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
ENV EARTHSYNC_PORT=3000
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home appuser
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/server/src /app/src

ENV PATH="/app/.venv/bin:$PATH"
USER appuser
EXPOSE 3000
# Honor EARTHSYNC_PORT (shell form so the variable is expanded at runtime).
CMD uvicorn earthsync_server.main:app --host 0.0.0.0 --port "${EARTHSYNC_PORT}"
