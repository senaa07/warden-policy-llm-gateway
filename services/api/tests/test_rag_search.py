from typing import Any

from warden_api.rag_search import rrf, search


def test_rrf_order() -> None:
    assert rrf([["a", "b", "c"], ["c", "a"]]) == ["a", "c", "b"]


async def test_empty_query_returns_empty() -> None:
    class Boom:
        def __getattr__(self, name: str) -> Any:
            raise AssertionError("DB touched")

    class Emb:
        async def embed(self, texts: list[str]) -> list[list[float]]:
            raise AssertionError("embedder called")

    assert await search(Boom(), Emb(), "   ", "bob") == []
    assert await search(Boom(), Emb(), "", "bob") == []
    assert await search(Boom(), Emb(), "?! ...", "bob") == []
