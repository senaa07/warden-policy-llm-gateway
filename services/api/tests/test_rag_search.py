from typing import Any

from warden_api.rag_search import rrf, search


async def test_rrf_order_and_empty_query() -> None:
    # test_rrf_order
    assert rrf([["a", "b", "c"], ["c", "a"]]) == ["a", "c", "b"]

    # test_empty_query_returns_empty
    class Boom:
        def __getattr__(self, name: str) -> Any:
            raise AssertionError("DB touched")

    class Emb:
        async def embed(self, texts: list[str]) -> list[list[float]]:
            raise AssertionError("embedder called")

    assert await search(Boom(), Emb(), "   ", "bob") == []
    assert await search(Boom(), Emb(), "", "bob") == []
    assert await search(Boom(), Emb(), "?! ...", "bob") == []
