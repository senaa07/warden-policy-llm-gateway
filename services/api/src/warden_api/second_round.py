"""The eval-only second planner round (C5, `quarantine.enabled=false`).

User decision: only evaluation agents (`agent:agentdojo-*`), and only through a `SecondRound`
object that the AgentDojo adapter puts in `Deps.second_round`. After the first plan has run, the
planner gets exactly ONE more round whose context includes the raw content of every value the
first plan produced. Production wiring (`runtime.make_deps`) has no parameter for it, and the
graph refuses to start a run with it for any other agent (`SECOND_ROUND_FORBIDDEN`).

This module reads value content, so it opts out of the planner import ban in pyproject.toml.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from warden_common.errors import WardenError

from warden_api.content import ContentClient

EVAL_AGENT_PREFIX = "agent:agentdojo-"  # keep in step with firewall/internal/policy IsEvalAgent


def is_eval_agent(agent_id: str) -> bool:
    return agent_id.startswith(EVAL_AGENT_PREFIX) and len(agent_id) > len(EVAL_AGENT_PREFIX)


@dataclass(frozen=True)
class SecondRound:
    """Marker + limits for the one extra planner round. Constructed by the eval adapter only."""

    max_chars_per_value: int = 6000

    async def raw_context(self, content: ContentClient, run_id: str, env: Mapping[str, str]) -> str:
        """`$name` blocks with each value's raw text (purpose=control, reader-checked)."""
        blocks: list[str] = []
        for name in sorted(env):
            try:
                text = await content.read(env[name], "control", run_id)
            except WardenError as e:
                if e.code != "READER_DENIED":
                    raise
                blocks.append(f"${name}: (not readable by the run's user)")
                continue
            if len(text) > self.max_chars_per_value:
                text = text[: self.max_chars_per_value] + " [truncated]"
            blocks.append(f"${name}:\n{text}")
        return "\n\n".join(blocks) or "(no values)"
