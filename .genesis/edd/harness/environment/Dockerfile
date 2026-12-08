# The application's Python code with its locked dependencies, installed the
# way the project's own Dockerfile installs them. The dashboard frontend and
# the Rust egress worker are left out: an owner forward reaches neither.
FROM ghcr.io/astral-sh/uv:0.13.12 AS uv-bin

FROM python:3.14-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy

WORKDIR /app

COPY --from=uv-bin /uv /usr/local/bin/

RUN python -m venv --without-pip /opt/venv
ENV PATH="/opt/venv/bin:/usr/local/bin:$PATH"

COPY pyproject.toml uv.lock ./
# No BuildKit cache mount: the classic builder, which some Docker setups
# still use, does not know it. The layer itself is cached.
RUN uv sync --frozen --no-dev --no-install-project --no-cache --extra metrics --extra tracing

COPY app app
COPY config config
