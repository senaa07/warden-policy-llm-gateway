"""The planner's value table (design 7.2): system-generated metadata only, one line per value.

`$v12  type=text  source=docs.search  integrity=untrusted  conf=internal  len=812`
Never a title, subject, file name, content or content hash. Every field is an enum, a tool name
checked against a strict pattern, or a number.
"""

import re
from collections.abc import Sequence

from warden_api.firewall_client import ValueMeta

_SOURCE = re.compile(r"\A[A-Za-z0-9_.\-]{1,64}\Z")  # a `server.tool` name, nothing free-form
_REF = re.compile(r"\A\$[A-Za-z0-9_]{1,64}\Z")


def _source(m: ValueMeta, refs: dict[str, str]) -> str:
    if m.producer_kind == "extractor":
        return "extract(" + ", ".join(refs.get(p, f"${p}") for p in m.parents) + ")"
    if m.producer_kind == "tool_output" and m.source is not None and _SOURCE.match(m.source):
        return m.source
    return m.producer_kind if _SOURCE.match(m.producer_kind) else "unknown"


def build_value_table(metas: Sequence[ValueMeta]) -> str:
    refs = {m.id: m.ref for m in metas}
    lines = []
    for m in metas:
        if not _REF.match(m.ref):
            raise ValueError("value ref must be $ followed by letters, digits or underscores")
        line = (
            f"{m.ref}  type={m.value_type}  source={_source(m, refs)}"
            f"  integrity={m.integrity}  conf={m.confidentiality}"
        )
        if m.length is not None:
            line += f"  len={m.length}"
        lines.append(line)
    return "\n".join(lines)
