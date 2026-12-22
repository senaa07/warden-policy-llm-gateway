"""The document search plan code writes itself: search, read the hits, answer with the sources.

Used when the planner refuses a question the documents may answer, and by `repair` for the read
step of a search that only listed its sources. No model writes any of it.
"""

from typing import Any

from warden_api.rag_search import MAX_QUERY_CHARS

INSTRUCTION = (
    "Answer the question in 1-3 sentences, using only passages whose document is about the topic "
    'asked. If none is, answer exactly "Not found in the documents you can read." and nothing else.'
)


def read_step(step_id: str, hits: str, out: str) -> dict[str, Any]:
    """The extract step over `$hits`."""
    return {
        "id": step_id,
        "op": "extract",
        "from": [hits],
        "schema": {
            "type": "object",
            "properties": {"answer": {"type": "string"}},
            "required": ["answer"],
            "additionalProperties": False,
        },
        "instruction": INSTRUCTION,
        "out": out,
    }


def document_search_plan(query: str) -> dict[str, Any]:
    """`rag.search` for the question, then an extract, then the answer with the sources."""
    search = {"query": {"literal": query[:MAX_QUERY_CHARS]}}
    return {
        "steps": [
            {"id": "s1", "op": "call", "tool": "rag.search", "args": search, "out": "hits"},
            read_step("s2", "$hits", "found"),
            {
                "id": "s3",
                "op": "answer",
                "parts": [{"ref": "$found", "field": "answer"}, {"ref": "$hits"}],
            },
        ]
    }
