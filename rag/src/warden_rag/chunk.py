"""Word-based chunking: a token is a whitespace-separated word (the builder's approximation).

A chunk is a slice of the original text, so tables and lists keep their lines. It ends at a paragraph,
line or sentence end when one lies in its last quarter, otherwise at the word limit.
"""

import os
import re

DEFAULT_SIZE = 512
# 1000 words are about 1300-1900 tokens; the embedder reads 2048 and would drop the rest silently.
MIN_SIZE, MAX_SIZE = 50, 1000


def chunk_size() -> int:
    """RAG_CHUNK_SIZE, in words. A value outside the limits is refused, never clamped."""
    raw = os.environ.get("RAG_CHUNK_SIZE", "").strip() or str(DEFAULT_SIZE)
    if not raw.isascii() or not raw.isdigit() or not MIN_SIZE <= int(raw) <= MAX_SIZE:
        raise ValueError(f"RAG_CHUNK_SIZE must be a whole number from {MIN_SIZE} to {MAX_SIZE}")
    return int(raw)


def chunk(body: str, size: int = DEFAULT_SIZE) -> list[str]:
    """Chunks of at most `size` words; each repeats the last size/8 words of the one before."""
    if size < 8:
        raise ValueError("need size >= 8")
    words = list(re.finditer(r"\S+", body))
    out: list[str] = []
    start = 0
    while start < len(words):
        end = min(start + size, len(words))
        if end < len(words):
            end = _cut(body, words, end - size // 4, end)
        out.append(body[words[start].start() : words[end - 1].end()])
        if end == len(words):
            break
        start = end - size // 8
    return out


def _cut(body: str, words: list[re.Match[str]], low: int, high: int) -> int:
    """The last good place to end in (low, high]: after a paragraph, else a line, else a sentence."""
    for good in (r"\s*\n\s*\n\s*", r"\s*\n\s*", None):
        for end in range(high, low, -1):
            gap = body[words[end - 1].end() : words[end].start()]
            if re.fullmatch(good, gap) if good else words[end - 1][0].endswith((".", "!", "?")):
                return end
    return high
