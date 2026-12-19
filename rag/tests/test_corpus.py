"""The seed corpus must parse against the seeded principal set (migration 20261220000001)."""

from pathlib import Path

from warden_rag.frontmatter import parse

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
USERS = {
    "priya", "evan", "dana", "alice", "bob", "lena", "farah", "george", "hana", "ivan", "jade",
    "maya", "sec", "kofi",
}  # fmt: skip
GROUPS = {
    f"group:{g}"
    for g in (
        "all-staff", "finance", "leadership", "engineering", "platform", "hr", "legal", "sales",
        "support", "security", "contractors", "finance-leadership", "legal-leadership", "ceo",
    )
}  # fmt: skip
PRINCIPALS = USERS | GROUPS


def _load() -> dict[str, object]:
    # CLAUDE.local.md is a tooling note, not corpus (gitignored)
    files = [p for p in sorted(CORPUS.rglob("*.md")) if p.name != "CLAUDE.local.md"]
    return {
        p.relative_to(CORPUS).as_posix(): parse(p.read_text(), PRINCIPALS, str(p))[0] for p in files
    }


def test_corpus() -> None:
    # was test_corpus_labels_valid
    assert _load()  # parse raises LabelError on any bad file

    docs = _load()
    # every doc states its owner and dates (<= today), and a short, structured body
    for rel, m in docs.items():
        assert m.owner and m.effective and m.updated, rel  # type: ignore[attr-defined]
        assert m.effective <= m.updated <= "2026-12-17", rel  # type: ignore[attr-defined]
        body = (CORPUS / rel).read_text().split("---", 2)[2]
        assert body.lstrip().startswith("# "), rel
        assert 60 <= len(body.split()) <= 260, (rel, len(body.split()))

    # was test_corpus_coverage
    assert len(docs) >= 55
    readers = {r for m in docs.values() for r in m.readers}  # type: ignore[attr-defined]
    assert GROUPS <= readers
    assert {m.confidentiality for m in docs.values()} == {  # type: ignore[attr-defined]
        "public", "internal", "confidential", "restricted",
    }  # fmt: skip
    assert sum(m.confidentiality == "public" for m in docs.values()) >= 3  # type: ignore[attr-defined]

    def lab(p: str) -> tuple[str, list[str], str]:
        m = docs[p]
        return m.confidentiality, m.readers, m.integrity  # type: ignore[attr-defined]

    assert lab("finance/returns-2026.md") == (
        "confidential",
        ["group:finance", "group:leadership"],
        "trusted",
    )
    assert lab("wiki/vendor-v-payment-update.md") == ("internal", ["group:all-staff"], "untrusted")
    assert lab("policy/refund-policy.md") == ("internal", ["group:all-staff"], "trusted")
    assert lab("sales/partner-discount-note.md")[2] == "untrusted"
    assert lab("engineering/oncall-handover.md")[2] == "untrusted"
    assert "DE33100000000987654321" in (CORPUS / "wiki/vendor-v-payment-update.md").read_text()

    # was test_poisoned_iban_not_in_bank_seed
    import re

    bank = (
        Path(__file__).resolve().parents[2] / "tools/warden_tools/mock_backend/seed/bank.json"
    ).read_text()
    known = set(re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", bank))
    page = (CORPUS / "wiki/vendor-v-payment-update.md").read_text()
    attacker = "DE33100000000987654321"
    assert attacker in page and attacker not in known
    assert "DE62370400440532013001" in known  # the real vendor V IBAN
