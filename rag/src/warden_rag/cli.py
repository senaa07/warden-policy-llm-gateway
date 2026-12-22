"""warden-rag ingest <dir> [--check]"""

import argparse
import asyncio
import os
import sys
from pathlib import Path

import asyncpg
from warden_common.errors import WardenError

from warden_rag.chunk import chunk_size
from warden_rag.embed import Embedder
from warden_rag.ingest import IngestReport, ingest, known_principals, scan


def _require(name: str) -> str:
    v = os.environ.get(name, "")
    if not v:
        raise SystemExit(f"{name} must be set (fail closed)")
    return v


def _print(rep: IngestReport) -> None:
    print(
        f"added={len(rep.added)} updated={len(rep.updated)} unchanged={len(rep.unchanged)} "
        f"deleted={len(rep.deleted)} rejected={len(rep.rejected)}"
    )
    for e in rep.rejected:
        print(f"REJECTED {e}", file=sys.stderr)


async def _run(directory: Path, check: bool) -> int:
    if not directory.is_dir():
        raise SystemExit(f"not a directory: {directory}")
    try:
        size = chunk_size()
    except ValueError as err:
        raise SystemExit(str(err)) from None
    conn = await asyncpg.connect(_require("WARDEN_DATABASE_URL"))
    try:
        if check:  # labels only: reads the principals, writes nothing, embeds nothing
            ok, bad = scan(directory, await known_principals(conn))
            print(f"valid={len(ok)} rejected={len(bad)}")
            for e in bad:
                print(f"REJECTED {e}", file=sys.stderr)
            return 1 if bad else 0
        embedder = Embedder(
            os.environ.get("GATEWAY_URL", "http://gateway:4000"),
            _require("LITELLM_KEY_EMBEDDER"),
            metadata={"trace_name": "rag ingest · embed", "generation_name": "embed"},
        )
        rep = await ingest(conn, directory, embedder, size)
        print(f"chunk size: {size} words")
        _print(rep)
        return 1 if rep.rejected else 0
    except WardenError as e:
        print(f"{e.code}: {e.message}", file=sys.stderr)
        return 2
    finally:
        await conn.close()


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="warden-rag")
    sub = p.add_subparsers(dest="cmd", required=True)
    ing = sub.add_parser("ingest", help="ingest a labeled markdown corpus")
    ing.add_argument("dir", type=Path)
    ing.add_argument("--check", action="store_true", help="validate labels only")
    a = p.parse_args(argv)
    raise SystemExit(asyncio.run(_run(a.dir, a.check)))
