# syntax=docker/dockerfile:1.7

# ---- Stage 1: Pure-Python Wheel & Hashed Binary Dependency Builder ----
FROM python:3.12-slim AS builder

ENV PYTHONSAFEPATH=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=0 \
    UV_LINK_MODE=copy

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /usr/local/bin/uv

WORKDIR /build
COPY pyproject.toml uv.lock README.md ./
COPY src ./src

# 1. Build pure-Python universal wheel and assert py3-none-any.whl
RUN uv build --wheel --out-dir /wheels && \
    test "$(ls /wheels/*py3-none-any.whl | wc -l)" -eq 1

# 2. Export cryptographically hashed runtime dependencies and download binary wheels only
RUN uv export --frozen --no-dev --no-emit-project --format requirements.txt -o /build/requirements.txt && \
    python -m pip download \
      --no-cache-dir \
      --only-binary=:all: \
      --require-hashes \
      --dest /wheels \
      -r /build/requirements.txt

# ---- Stage 2: Hardened Rootless Runtime (USER 1000:1000, PYTHONSAFEPATH=1) ----
FROM python:3.12-slim AS runtime

ENV PYTHONSAFEPATH=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/agylink \
    XDG_STATE_HOME=/var/lib/mcp-agy-link/state \
    XDG_CACHE_HOME=/var/cache/mcp-agy-link \
    MCP_AGY_DEFAULT_DIR=/workspace \
    PATH="/opt/venv/bin:$PATH"

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      bubblewrap \
      ca-certificates \
      curl \
      git \
      nodejs \
      npm \
      openssh-client && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 1000 agylink && \
    useradd --uid 1000 --gid 1000 --create-home --home-dir /home/agylink --shell /usr/sbin/nologin agylink && \
    install -d -m 0700 -o 1000 -g 1000 /var/lib/mcp-agy-link/state /var/cache/mcp-agy-link && \
    install -d -m 0755 -o 1000 -g 1000 /workspace

RUN python -m venv /opt/venv
COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /uvx /usr/local/bin/
COPY --from=builder /wheels /tmp/wheels
COPY scripts/check_licenses.py /tmp/check_licenses.py
RUN /opt/venv/bin/pip install \
      --no-cache-dir \
      --no-index \
      --find-links=/tmp/wheels \
      --only-binary=:all: \
      --no-deps \
      /tmp/wheels/*.whl && \
    /opt/venv/bin/python -P -s /tmp/check_licenses.py && \
    /opt/venv/bin/pip uninstall -y pip && \
    rm -rf /tmp/wheels /tmp/check_licenses.py

WORKDIR /workspace
USER 1000:1000

EXPOSE 8787

ENTRYPOINT ["mcp-agy-link"]
CMD ["up", "--bind", "127.0.0.1", "--port", "8787"]
