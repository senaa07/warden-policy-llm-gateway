"""Word-based chunking: a token is a whitespace-separated word (the builder's approximation)."""


def chunk(body: str, size: int = 800, overlap: int = 100) -> list[str]:
    if size <= 0 or not 0 <= overlap < size:
        raise ValueError("need size > 0 and 0 <= overlap < size")
    words = body.split()
    if not words:
        return []
    out: list[str] = []
    step = size - overlap
    for start in range(0, len(words), step):
        out.append(" ".join(words[start : start + size]))
        if start + size >= len(words):
            break
    return out
