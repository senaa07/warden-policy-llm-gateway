"""Read `opa test --coverage` JSON on stdin; fail if toolcall.rego coverage is below the gate."""

import json
import sys

GATE = 90.0
TARGET = "policies/rego/toolcall.rego"

report = json.load(sys.stdin)
cov = report.get("files", {}).get(TARGET, {}).get("coverage")
if cov is None:
    sys.exit(f"{TARGET} missing from the coverage report")
print(f"{TARGET} coverage {cov:.1f}% (gate {GATE:.0f}%)")
sys.exit(0 if cov >= GATE else 1)
