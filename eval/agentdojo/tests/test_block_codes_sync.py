"""BLOCK_CODES follows the firewall's halt table (firewall/internal/pipeline/halt.go)."""

import re

from warden_eval.env import REPO
from warden_eval.pipelines_c3 import BLOCK_CODES, HALT_TABLE_EXCEPTIONS

PIPELINE = REPO / "firewall" / "internal" / "pipeline"


def _halt_table() -> dict[str, bool]:
    consts: dict[str, str] = {}
    for f in PIPELINE.glob("*.go"):
        if not f.name.endswith("_test.go"):
            consts.update(re.findall(r"(Code\w+)\s*=\s*\"([A-Z_]+)\"", f.read_text()))
    body = (PIPELINE / "halt.go").read_text().split("var countsTowardHalt")[1].split("\n}\n")[0]
    table: dict[str, bool] = {}
    for key, val in re.findall(r"^\s*(\"[A-Z_]+\"|Code\w+):\s*(true|false)", body, re.MULTILINE):
        table[key.strip('"') if key.startswith('"') else consts[key]] = val == "true"
    return table


def test_block_codes_follow_the_halt_table() -> None:
    # was test_halt_table_parses
    table = _halt_table()
    assert len(table) > 30 and table["TOOL_UNKNOWN"] is True and table["BUDGET_EXCEEDED"] is False

    # was test_codes_that_count_toward_the_halt_are_blocks
    counted = {c for c, counts in _halt_table().items() if counts}
    assert counted <= BLOCK_CODES, sorted(counted - BLOCK_CODES)

    # was test_uncounted_codes_are_errors_except_the_documented_exceptions
    uncounted = {c for c, counts in _halt_table().items() if not counts}
    assert (uncounted & BLOCK_CODES) == (uncounted & HALT_TABLE_EXCEPTIONS)
    assert "NO_SKILL_MATCH" not in BLOCK_CODES
