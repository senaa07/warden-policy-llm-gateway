FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
COPY libs/warden_common ./libs/warden_common
COPY tools ./tools
RUN uv sync --frozen --package warden-tools --no-dev
RUN useradd --system --no-create-home warden
USER warden
ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8100 8200
ENTRYPOINT ["python", "-m", "warden_tools"]
CMD ["backend"]
