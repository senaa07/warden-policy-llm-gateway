"""The embedder is shared with the api: one path (gateway `embedder` key), one model name."""

from typing import Protocol

from warden_common.embedder import Embedder


class EmbedderLike(Protocol):
    @property
    def model(self) -> str: ...

    async def embed(self, texts: list[str]) -> list[list[float]]: ...


__all__ = ["Embedder", "EmbedderLike"]
