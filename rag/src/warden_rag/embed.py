"""The embedder is shared with the api: one path (gateway `embedder` key); the model identity is
the registry row (current_embed_model)."""

from typing import Protocol

from warden_common.embedder import Embedder, current_embed_model


class EmbedderLike(Protocol):
    async def embed(self, texts: list[str]) -> list[list[float]]: ...


__all__ = ["Embedder", "EmbedderLike", "current_embed_model"]
