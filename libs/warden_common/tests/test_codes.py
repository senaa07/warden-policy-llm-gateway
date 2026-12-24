"""One list of result codes for the firewall, the tools and the api."""

import json
import re
from pathlib import Path

from warden_common.codes import CODES, REASONS, code_of, ran

ROOT = Path(__file__).resolve().parents[3]
API = "services/api/src/warden_api"
# where a reason is made, and how
MADE = {
    "firewall/internal/pipeline/*.go": r'\bCode\w+\s*=\s*"([A-Z_]+)"',
    "firewall/internal/capability/capability.go": r'"((?:CAPABILITY|BUDGET)_[A-Z_]+)"',
    "firewall/internal/api/runs.go": r'WriteError\([^"]*"([A-Z_]+)"',
    "firewall/internal/api/values.go": r'WriteError\([^"]*"([A-Z_]+)"',
    "policies/rego/toolcall.rego": r'"([A-Z]+(?:_[A-Z]+)+)"',
    "tools/warden_tools/**/*.py": r'(?:tool_error|WardenError)\(\s*"([A-Z_]+)"',
    f"{API}/executor.py": r'RunStop\(\s*"\w+",\s*"([A-Z_]+)"',
}
# not a result of a tool call
OTHER = {"DEMO_RESET_DISABLED"}


def test_the_list_is_valid_and_the_copy_is_equal() -> None:
    src = ROOT / "libs/warden_common/src/warden_common/codes.json"
    assert src.read_bytes() == (ROOT / "firewall/internal/codes/codes.json").read_bytes()
    doc = json.loads(src.read_text())
    listed = [c["name"] for c in doc["codes"]] + [r for v in doc["reasons"].values() for r in v]
    assert len(listed) == len(set(listed)) == len(REASONS), "a reason has exactly one code"
    assert set(REASONS.values()) == set(CODES) and all(200 <= c <= 599 for c in CODES)
    assert all(ran(r) == "no" for v in doc["trusted"].values() for r in v)


def test_every_reason_made_in_the_code_is_listed() -> None:
    for glob, pattern in MADE.items():
        files = [f for f in ROOT.glob(glob) if not f.name.endswith("_test.go")]
        found = {r for f in files for r in re.findall(pattern, f.read_text())}
        assert found, glob
        assert not found - set(REASONS) - OTHER, glob


def test_an_unknown_reason_may_have_run() -> None:
    assert [(code_of(r), ran(r)) for r in ("NEW", "", None)] == [(520, "unknown")] * 3
