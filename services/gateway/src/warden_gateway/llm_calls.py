"""`llm_calls` writer. Cost is always 0 (subscription / local; DB CHECK enforces it)."""

from typing import Any, Literal

_SQL = (
    "INSERT INTO llm_calls (run_id, role, provider, model, input_tokens, output_tokens,"
    " cost_usd, latency_ms) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
)


async def insert(
    pool: Any,
    run_id: str | None,
    role: str,
    provider: Literal["ollama", "claude-max"],
    model: str,
    input_tokens: int,
    output_tokens: int,
    latency_ms: int,
) -> None:
    await pool.execute(
        _SQL, run_id, role, provider, model, input_tokens, output_tokens, 0, latency_ms
    )
