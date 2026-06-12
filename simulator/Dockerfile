# Build context is the repo root (see docker-compose.yml) so the workspace
# uv.lock is available for a reproducible, frozen install.
FROM python:3.13-slim AS builder
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

COPY pyproject.toml uv.lock ./
COPY server/pyproject.toml server/pyproject.toml
COPY simulator/pyproject.toml simulator/pyproject.toml
COPY firmware/pyproject.toml firmware/pyproject.toml
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project --package earthsync-simulator

COPY simulator/src simulator/src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package earthsync-simulator

FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
RUN useradd --create-home appuser
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/simulator/src /app/src

ENV PATH="/app/.venv/bin:$PATH"
USER appuser
CMD ["python", "-m", "earthsync_simulator.main"]
