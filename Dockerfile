FROM ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c AS uv

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS build

ENV UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY --from=uv /uv /bin/uv

# The project uses a src/ layout: install it as a package so hawksift is importable.
COPY pyproject.toml uv.lock ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PATH="/app/.venv/bin:$PATH"

WORKDIR /app

# Run with --cap-drop=ALL --cap-add=NET_ADMIN --cap-add=DAC_OVERRIDE for least privilege.
# Install UFW for the Linux firewall
RUN apt-get update && apt-get install -y ufw iproute2 && rm -rf /var/lib/apt/lists/*

COPY --from=build /app/.venv ./.venv

ENTRYPOINT ["python", "-m", "hawksift.cli"]
