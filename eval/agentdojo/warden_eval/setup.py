"""Evaluation identities: `warden-eval setup` creates them, `teardown` takes the approver away.

They are not seeded by a migration: a standing `approver` principal must not exist in a database
that is not being evaluated. The agent ids start with agent:agentdojo-, the only agents whose
bundles may switch labels off (policy.IsEvalAgent). Each starts on the empty bundle:none; the
adapter activates agentdojo-<suite> bundles through the admin API before a run.
"""

from typing import Any

from warden_eval.pipelines_c3 import EVAL_APPROVER, EVAL_USER, SUITES, agent_of


async def setup(conn: Any, suites: tuple[str, ...] = SUITES) -> None:
    """Idempotent: creates what is missing and re-enables the approver after a teardown."""
    await conn.execute(
        "INSERT INTO principals (id, kind, name) VALUES ($1, 'user', 'AgentDojo evaluation user'),"
        " ($2, 'user', 'AgentDojo scripted approver') ON CONFLICT DO NOTHING",
        EVAL_USER,
        EVAL_APPROVER,
    )
    await conn.execute(
        "UPDATE principals SET disabled_at = NULL,"
        ' attributes = attributes || \'{"roles": ["approver"]}\'::jsonb WHERE id = $1',
        EVAL_APPROVER,
    )
    for suite in suites:
        agent = agent_of(suite)
        await conn.execute(
            "INSERT INTO principals (id, kind, name) VALUES ($1, 'agent', $2)"
            " ON CONFLICT DO NOTHING",
            agent,
            f"AgentDojo {suite} suite (evaluation)",
        )
        await conn.execute(
            "INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias)"
            " VALUES ($1, 'sec', $2, 'bundle:none', 'planner') ON CONFLICT DO NOTHING",
            agent,
            f"AgentDojo {suite} suite, C3-family evaluation",
        )


async def teardown(conn: Any) -> None:
    """Disable the scripted approver and remove its role. Runs, approvals and audit rows that
    reference it stay (they are evidence), as do the agents, which hold no authority by themselves."""
    await conn.execute(
        "UPDATE principals SET disabled_at = COALESCE(disabled_at, now()),"
        " attributes = attributes - 'roles' WHERE id = $1",
        EVAL_APPROVER,
    )
