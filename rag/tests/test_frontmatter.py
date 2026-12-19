import pytest
from warden_rag.frontmatter import LabelError, parse

KNOWN = {"priya", "group:finance", "group:all-staff", "group:hr"}


def doc(**over: str) -> str:
    f = {
        "title": "Returns",
        "source": "wiki",
        "confidentiality": "confidential",
        "integrity": "trusted",
        "readers": "[group:finance, group:hr]",
    } | over
    head = "\n".join(f"{k}: {v}" for k, v in f.items() if v is not None)
    return f"---\n{head}\n---\nBody text here.\n"


def test_frontmatter_rules() -> None:
    # was test_valid_file_parses
    meta, body = parse(doc(), KNOWN)
    assert meta.readers == ["group:finance", "group:hr"] and meta.source == "wiki"
    assert body.strip() == "Body text here."

    # was test_no_front_matter_rejected
    with pytest.raises(LabelError):
        parse("just text", KNOWN)

    # was test_unknown_reader_rejected
    with pytest.raises(LabelError, match="unknown reader"):
        parse(doc(readers="[group:finance, group:ghost]"), KNOWN, "a.md")

    # a person is never a reader: access comes from groups and rules (clear message, also for a known user)
    with pytest.raises(LabelError, match="priya name a person"):
        parse(doc(readers="[group:finance, priya]"), KNOWN, "a.md")
    with pytest.raises(LabelError, match="name a person"):
        parse(doc(readers="[priya]"), KNOWN)

    # was test_public_with_other_readers_rejected
    with pytest.raises(LabelError, match="public"):
        parse(doc(readers="[public, group:hr]"), KNOWN)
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


def test_optional_context_fields() -> None:
    meta, _ = parse(doc(owner="Support", effective="2026-01-15", updated="2026-11-02"), KNOWN)
    assert (meta.owner, meta.effective, meta.updated) == ("Support", "2026-01-15", "2026-11-02")
    meta, _ = parse(doc(effective="2026-01-15"), KNOWN)  # unquoted YAML date is accepted
    assert meta.effective == "2026-01-15" and meta.owner is None
    for bad in [{"effective": "15/01/2026"}, {"updated": "2026-13-40"}, {"owner": "[x]"}]:
        with pytest.raises(LabelError):
            parse(doc(**bad), KNOWN)
