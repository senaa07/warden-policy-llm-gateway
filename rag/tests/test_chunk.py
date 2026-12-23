import itertools

import pytest
from warden_rag.chunk import chunk, chunk_size


def test_chunking() -> None:
    # was test_chunk_overlap
    words = [f"w{i}" for i in range(2000)]
    parts = [p.split() for p in chunk(" ".join(words))]
    assert all(len(p) <= 512 for p in parts)
    assert [w for p in parts[:1] for w in p] == words[:512]
    for a, b in itertools.pairwise(parts):
        assert a[-64:] == b[:64]
    assert parts[-1][-1] == "w1999"

    # was test_short_body_one_chunk
    assert chunk("a few words") == ["a few words"]
    assert chunk("   ") == []

    # tables and lists keep their lines, and a chunk ends at a paragraph near its limit
    table = "| Tier | Discount |\n|---|---|\n| Gold | 12% |"
    assert chunk(table) == [table]
    first = " ".join(["a"] * 90)
    assert chunk(f"{first}\n\n" + " ".join(["b"] * 60), 100)[0] == first


def test_chunk_size_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAG_CHUNK_SIZE", "")
    assert chunk_size() == 512
    monkeypatch.setenv("RAG_CHUNK_SIZE", "300")
    assert chunk_size() == 300
    for bad in ("49", "1001", "-5", "abc", "1e2", "51.5"):
        monkeypatch.setenv("RAG_CHUNK_SIZE", bad)
        with pytest.raises(ValueError):
            chunk_size()
