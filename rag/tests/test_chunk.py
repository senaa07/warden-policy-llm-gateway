import itertools

from warden_rag.chunk import chunk


def test_chunking() -> None:
    # was test_chunk_overlap
    words = [f"w{i}" for i in range(2000)]
    parts = [p.split() for p in chunk(" ".join(words))]
    assert all(len(p) <= 800 for p in parts)
    assert [w for p in parts[:1] for w in p] == words[:800]
    for a, b in itertools.pairwise(parts):
        assert a[-100:] == b[:100]
    assert parts[-1][-1] == "w1999"

    # was test_short_body_one_chunk
    assert chunk("a few words") == ["a few words"]
    assert chunk("   ") == []
