# Build context: repo root. The base ships litellm 1.113.4 (== uv.lock) on Python 3.13 in /app/.venv.
ARG UV_VERSION=0.9.26
FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

# Resolve the exact locked requirement set for warden-gateway (litellm included, so versions
# stay identical to what the unit tests ran against).
# uv's own image is distroless; the python variant has the shell RUN needs.
FROM ghcr.io/astral-sh/uv:${UV_VERSION}-python3.12-bookworm-slim AS reqs
WORKDIR /src
COPY pyproject.toml uv.lock .python-version ./
COPY libs/warden_common ./libs/warden_common
COPY services ./services
RUN uv export --package warden-gateway --no-dev --frozen --no-emit-workspace --no-hashes \
    --no-annotate -o /requirements.txt

FROM ghcr.io/berriai/litellm:v1.113.4
USER root
COPY --from=uv /uv /usr/local/bin/uv
COPY --from=reqs /requirements.txt /tmp/requirements.txt
# claude-agent-sdk's Linux wheel bundles the pinned `claude` CLI binary (no Node/npm needed).
RUN uv pip install --python /app/.venv/bin/python --no-cache -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
COPY services/gateway/src/warden_gateway /tmp/warden_gateway
COPY services/gateway/pyproject.toml /tmp/gw/
RUN mkdir -p /tmp/gw/src && mv /tmp/warden_gateway /tmp/gw/src/warden_gateway \
 && uv pip install --python /app/.venv/bin/python --no-cache --no-deps /tmp/gw \
 && rm -rf /tmp/gw /usr/local/bin/uv
COPY services/gateway/config.yaml /app/config.yaml
# Non-root with a writable, empty ~/.claude (the CLI writes session state there).
RUN mkdir -p /home/warden/.claude && chown -R 65532:65532 /home/warden
USER 65532:65532
ENV HOME=/home/warden
EXPOSE 4000
CMD ["--config", "/app/config.yaml", "--host", "0.0.0.0", "--port", "4000"]
