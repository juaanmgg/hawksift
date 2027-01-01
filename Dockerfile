FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build

ENV UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY --from=uv /uv /bin/uv

# The project uses a src/ layout: install it as a package so hawksift is importable.
COPY pyproject.toml uv.lock ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PATH="/app/.venv/bin:$PATH"

WORKDIR /app

# Run with --cap-drop=ALL --cap-add=NET_ADMIN for least privilege.
# Install UFW for the Linux firewall
RUN apt-get update && apt-get install -y ufw iproute2 && rm -rf /var/lib/apt/lists/*

COPY --from=build /app/.venv ./.venv

ENTRYPOINT ["python", "-m", "hawksift.cli"]
