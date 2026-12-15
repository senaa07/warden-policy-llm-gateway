FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
COPY libs/warden_common ./libs/warden_common
COPY services/model_serving ./services/model_serving
RUN uv sync --frozen --package warden-model-serving --no-dev
RUN useradd --system --no-create-home warden
USER warden
ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8090
CMD ["uvicorn", "warden_model_serving.main:app", "--host", "0.0.0.0", "--port", "8090"]
