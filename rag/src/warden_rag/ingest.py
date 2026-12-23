"""Ingest a corpus directory into documents/chunks (idempotent, fail closed on labels)."""

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

import asyncpg

from warden_rag.chunk import DEFAULT_SIZE, chunk
from warden_rag.embed import EmbedderLike, current_embed_model
from warden_rag.frontmatter import DocMeta, LabelError, parse

BATCH = 16


@dataclass
class IngestReport:
    added: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    rejected: list[LabelError] = field(default_factory=list)


def doc_id(rel: str) -> str:
    return "doc-" + hashlib.sha256(rel.encode()).hexdigest()[:20]


def _vec(v: list[float]) -> str:
    return "[" + ",".join(repr(float(x)) for x in v) + "]"


async def _soft_delete(conn: asyncpg.Connection, doc: str) -> None:
    async with conn.transaction():
        await conn.execute("UPDATE documents SET deleted_at = now() WHERE id = $1", doc)
        await conn.execute("DELETE FROM chunks WHERE document_id = $1", doc)


async def known_principals(conn: asyncpg.Connection) -> set[str]:
    return {r["id"] for r in await conn.fetch("SELECT id FROM principals")}


def scan(
    corpus_dir: Path, principals: set[str]
) -> tuple[dict[str, tuple[DocMeta, str, bytes]], list[LabelError]]:
    """Parse every *.md under the directory: (rel path -> meta, body, sha256), rejected files."""
    ok: dict[str, tuple[DocMeta, str, bytes]] = {}
    bad: list[LabelError] = []
    for f in sorted(corpus_dir.rglob("*.md")):
        if f.name == "CLAUDE.local.md":  # local tooling note (gitignored), never corpus content
            continue
        rel = f.relative_to(corpus_dir).as_posix()
        raw = f.read_bytes()
        try:
            meta, body = parse(raw.decode("utf-8"), principals, rel)
        except UnicodeDecodeError:
            bad.append(LabelError(rel, "file is not valid UTF-8"))
            continue
        except LabelError as e:
            bad.append(e)
            continue
        ok[rel] = (meta, body, hashlib.sha256(raw).digest())
    return ok, bad


async def ingest(
    conn: asyncpg.Connection, corpus_dir: Path, embedder: EmbedderLike, size: int = DEFAULT_SIZE
) -> IngestReport:
    report = IngestReport()
    embed_model = await current_embed_model(conn)  # refuses unless exactly one approved embedder
    files, report.rejected = scan(corpus_dir, await known_principals(conn))
    rejected_paths = {e.path for e in report.rejected}

    existing = {
        r["path"]: r
        for r in await conn.fetch(
            "SELECT id, path, sha256, embed_model, chunk_size, deleted_at FROM documents"
            " WHERE path IS NOT NULL"
        )
    }
    for rel, (meta, body, sha) in files.items():
        row = existing.get(rel)
        if (
            row is not None
            and row["deleted_at"] is None
            and bytes(row["sha256"]) == sha
            and row["embed_model"] == embed_model  # a changed embedder re-embeds the document
            and row["chunk_size"] == size  # and a changed chunk size cuts it again
        ):
            report.unchanged.append(rel)
            continue
        pieces = chunk(body, size)
        if not pieces:
            report.rejected.append(LabelError(rel, "empty body"))
            rejected_paths.add(rel)
            continue
        vectors: list[list[float]] = []
        for i in range(0, len(pieces), BATCH):
            vectors += await embedder.embed(pieces[i : i + BATCH])
        did = doc_id(rel)
        async with conn.transaction():
            if row is None:
                await conn.execute(
                    """INSERT INTO documents (id, source, uri, title, confidentiality, readers,
                           integrity, sha256, path, embed_model, chunk_size)
                       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)""",
                    did, meta.source, f"rag://{rel}", meta.title, meta.confidentiality,
                    meta.readers, meta.integrity, sha, rel, embed_model, size,
                )  # fmt: skip
            else:
                await conn.execute(
                    """UPDATE documents SET source=$2, uri=$3, title=$4, confidentiality=$5,
                           readers=$6, integrity=$7, sha256=$8, embed_model=$9, chunk_size=$10,
                           ingested_at=now(), deleted_at=NULL WHERE id=$1""",
                    row["id"], meta.source, f"rag://{rel}", meta.title, meta.confidentiality,
                    meta.readers, meta.integrity, sha, embed_model, size,
                )  # fmt: skip
                did = row["id"]
                await conn.execute("DELETE FROM chunks WHERE document_id = $1", did)
            await conn.executemany(
                """INSERT INTO chunks (id, document_id, ordinal, content, embedding,
                       confidentiality, readers, integrity)
                   VALUES ($1, $2, $3, $4, $5::vector, $6, $7, $8)""",
                [
                    (f"{did}-{n}", did, n, text, _vec(v), meta.confidentiality, meta.readers,
                     meta.integrity)
                    for n, (text, v) in enumerate(zip(pieces, vectors, strict=True))
                ],
            )  # fmt: skip
        (report.added if row is None else report.updated).append(rel)

    # A file that is gone, or present but now rejected (bad labels, an unknown or offboarded reader,
    # an empty body), is soft-deleted and its chunks removed in one transaction: its previous labels
    # are not the file's current labels, so nothing of it may stay retrievable (fail closed). A
    # rejected file is reported in both `rejected` and `deleted`.
    for rel, row in existing.items():
        if row["deleted_at"] is not None or (rel in files and rel not in rejected_paths):
            continue
        await _soft_delete(conn, row["id"])
        report.deleted.append(rel)
    return report
