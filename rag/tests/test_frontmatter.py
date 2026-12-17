import pytest
from warden_rag.frontmatter import LabelError, parse

KNOWN = {"priya", "group:finance", "group:all-staff"}


def doc(**over: str) -> str:
    f = {
        "title": "Returns",
        "source": "wiki",
        "confidentiality": "confidential",
        "integrity": "trusted",
        "readers": "[group:finance, priya]",
    } | over
    head = "\n".join(f"{k}: {v}" for k, v in f.items() if v is not None)
    return f"---\n{head}\n---\nBody text here.\n"


def test_frontmatter_rules() -> None:
    # was test_valid_file_parses
    meta, body = parse(doc(), KNOWN)
    assert meta.readers == ["group:finance", "priya"] and meta.source == "wiki"
    assert body.strip() == "Body text here."

    # was test_no_front_matter_rejected
    with pytest.raises(LabelError):
        parse("just text", KNOWN)

    # was test_unknown_reader_rejected
    with pytest.raises(LabelError, match="unknown reader"):
        parse(doc(readers="[group:finance, ghost]"), KNOWN, "a.md")

    # was test_public_with_other_readers_rejected
    with pytest.raises(LabelError, match="public"):
        parse(doc(readers="[public, priya]"), KNOWN)
    parse(doc(readers="[public]", confidentiality="public"), KNOWN)  # public alone is fine


@pytest.mark.parametrize("missing", ["title", "source", "confidentiality", "integrity", "readers"])
def test_missing_label_rejected(missing: str) -> None:
    with pytest.raises(LabelError):
        parse(doc(**{missing: None}), KNOWN)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "over",
    [{"source": "email"}, {"confidentiality": "secret"}, {"integrity": "maybe"}, {"readers": "[]"}],
)
def test_invalid_label_rejected(over: dict[str, str]) -> None:
    with pytest.raises(LabelError):
        parse(doc(**over), KNOWN)
