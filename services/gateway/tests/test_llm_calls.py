from typing import Any

from warden_gateway import llm_calls


class Pool:
    def __init__(self) -> None:
        self.args: tuple[Any, ...] = ()

    async def execute(self, *args: Any) -> None:
        self.args = args


async def test_insert_params_cost_zero() -> None:
    p = Pool()
    await llm_calls.insert(p, "r1", "planner", "claude-max", "m", 1, 2, 30)
    sql, *params = p.args
    assert "INSERT INTO llm_calls" in sql
    assert params == ["r1", "planner", "claude-max", "m", 1, 2, 0, 30]
