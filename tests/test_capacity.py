import importlib.util
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "capacity", Path(__file__).resolve().parents[1] / "scripts" / "capacity.py"
)
assert spec and spec.loader
cap = importlib.util.module_from_spec(spec)
sys.modules["capacity"] = cap
spec.loader.exec_module(cap)


def lv(c: int, tp: float, p95: float = 1.0, errors: int = 0) -> "cap.Level":
    return cap.Level(c, 8, tp, p95 / 2, p95, errors)


def test_knee_and_limit() -> None:
    lim = {"plan": 60}
    # growth stops at 4 (1.05x): knee 3, limit floor(3 x 0.875) = 2
    levels = [lv(1, 1.0), lv(2, 1.8), lv(3, 2.4), lv(4, 2.5)]
    assert cap.knee_of(levels, lim) == 3 and cap.limit_of(3) == 2
    # one noisy level does not hide a later gain; growth counts from the knee, not from the dip
    assert cap.knee_of([lv(1, 1.0), lv(2, 0.9), lv(3, 1.5), lv(4, 1.6)], lim) == 3
    # p95 over the stage limit ends it even while throughput grows
    assert cap.knee_of([lv(1, 1.0), lv(2, 2.0, p95=61)], lim) == 1
    # an error ends it; even level 1 bad -> no knee, limit is still at least 1
    assert cap.knee_of([lv(1, 1.0), lv(2, 2.0, errors=1)], lim) == 1
    assert cap.knee_of([lv(1, 1.0, errors=1)], lim) is None and cap.limit_of(None) == 1
    assert cap.limit_of(16) == 14 and cap.limit_of(1) == 1


def test_measure_stops_at_the_knee_with_a_fake_stage(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    monkeypatch.setattr(cap, "docker_stats", dict)
    monkeypatch.setattr(cap, "LEVELS", (1, 2, 4, 8))
    monkeypatch.setattr(cap, "MIN_LEVEL_S", 0.0)
    state = {"active": 0}

    async def fake() -> str:  # a server with 2 slots: more parallel requests only queue
        state["active"] += 1
        await asyncio.sleep(0.01 * max(1, state["active"] - 1) if state["active"] > 2 else 0.01)
        state["active"] -= 1
        return "plan"

    st = cap.Stage("plan", {"plan": 60}, "", lambda c: fake)
    levels, _ = asyncio.run(cap.measure(st, fake, 30, lambda _m: None))
    assert levels[0].c == 1 and len(levels) <= 4
    assert cap.limit_of(cap.knee_of(levels, st.p95_limits)) >= 1
