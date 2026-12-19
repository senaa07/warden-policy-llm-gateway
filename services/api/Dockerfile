FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
COPY libs/warden_common ./libs/warden_common
COPY tools ./tools
COPY services/api ./services/api
RUN uv sync --frozen --package warden-api --no-dev
RUN useradd --system --no-create-home warden
USER warden
ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000 8001
CMD ["python", "-m", "warden_api.serve"]
