"""Production wiring of the Warden run graph: the one place that builds `Deps`.

It imports the content client and the extractor, so it opts out of the planner import ban in
pyproject.toml (the planner itself still cannot). Nothing here reads content.
"""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from warden_api.catalog import load_catalog
from warden_api.content import ContentClient
from warden_api.executor import RagSearcher
from warden_api.extractor import Extractor
from warden_api.firewall_client import FirewallClient, FirewallValues
from warden_api.graph import Deps, PlanFn, Pool, SelectFn, TellFn, TopicFn
from warden_api.planner import plan as planner_plan
from warden_api.skills import Skill

__all__ = ["Extractor", "Runtime", "make_deps"]  # Extractor is re-exported for main.py


@dataclass
class Runtime:
    graph: Any
    deps: Deps


def make_deps(
    *,
    firewall: FirewallClient,
    firewall_url: str,
    secret: str,
    pool: Any,
    skills: Mapping[str, Skill],
    select_fn: SelectFn,
    plan_fn: PlanFn | None = None,
    extractor: Extractor | None = None,
    content: ContentClient | None = None,
    rag: RagSearcher | None = None,
    topic_fn: TopicFn | None = None,
    tell_fn: TellFn | None = None,
) -> Deps:
    content = content or ContentClient(firewall_url, secret)
    ext = extractor or Extractor(content, FirewallValues(firewall_url, secret))

    async def catalog() -> Any:
        return await load_catalog(pool)

    pl: Pool = pool
    load: Callable[[], Awaitable[Any]] = catalog
    return Deps(
        firewall,
        content,
        ext,
        pl,
        load,
        plan_fn or planner_plan,
        select_fn,
        dict(skills),
        rag=rag,
        topic_fn=topic_fn,
        tell_fn=tell_fn,
    )
