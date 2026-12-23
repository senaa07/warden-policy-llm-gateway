import asyncio

import pytest
from warden_common.errors import WardenError
from warden_model_serving.limiter import ModelLimiter
from warden_model_serving.metrics import Metrics
from warden_model_serving.registry import ServedModel

M = ServedModel(
    id="m@abc",
    model_tag="m:latest",
    pinned_digest="sha256:abc",
    roles=("extractor",),
    status="approved",
    max_concurrency=1,
    keep_alive="30m",
    embedding_dim=None,
)


def _val(metrics: Metrics, g: str) -> float:
    return float(getattr(metrics, g).labels(M.id)._value.get())


async def _hold(lim: ModelLimiter, ev: asyncio.Event) -> None:
    async with lim.slot(M):
        await ev.wait()


async def test_fourth_request_rejected_immediately() -> None:
    lim = ModelLimiter(2, 5.0)
    ev = asyncio.Event()
    tasks = [asyncio.create_task(_hold(lim, ev)) for _ in range(3)]
    await asyncio.sleep(0.01)
    with pytest.raises(WardenError) as e:
        async with lim.slot(M):
            pass
    assert (e.value.code, e.value.status) == ("MODEL_BUSY", 503)
    ev.set()
    await asyncio.gather(*tasks)


async def test_queue_timeout() -> None:
    lim = ModelLimiter(2, 0.05)
    ev = asyncio.Event()
    t = asyncio.create_task(_hold(lim, ev))
    await asyncio.sleep(0.01)
    with pytest.raises(WardenError) as e:
        async with lim.slot(M):
            pass
    assert e.value.code == "MODEL_BUSY"
    ev.set()
    await t


async def test_cancellation_leaks_nothing() -> None:
    metrics = Metrics()
    lim = ModelLimiter(2, 5.0, metrics)
    ev = asyncio.Event()
    running = asyncio.create_task(_hold(lim, ev))
    await asyncio.sleep(0.01)
    queued = asyncio.create_task(_hold(lim, ev))
    await asyncio.sleep(0.01)
    assert _val(metrics, "queue_depth") == 1
    queued.cancel()
    running.cancel()
    await asyncio.gather(queued, running, return_exceptions=True)
    assert _val(metrics, "active") == 0
    assert _val(metrics, "queue_depth") == 0
    async with asyncio.timeout(0.5), lim.slot(M) as waited:
        assert waited < 0.1


async def test_measure_floor_raises_the_cap_only_when_set() -> None:
    ev = asyncio.Event()
    lim = ModelLimiter(0, 0.05, measure_floor=3)  # queue_max 0: any waiter is refused at once
    tasks = [asyncio.create_task(_hold(lim, ev)) for _ in range(3)]
    await asyncio.sleep(0.01)
    with pytest.raises(WardenError):
        async with lim.slot(M):
            pass
    ev.set()
    await asyncio.gather(*tasks)
    ev2 = asyncio.Event()
    plain = ModelLimiter(0, 0.05)
    t = asyncio.create_task(_hold(plain, ev2))
    await asyncio.sleep(0.01)
    with pytest.raises(WardenError):  # the default cap of 1 holds
        async with plain.slot(M):
            pass
    ev2.set()
    await t


async def test_urgent_goes_first_and_a_left_waiter_costs_nothing() -> None:
    lim, ev, order = ModelLimiter(9, 5.0), asyncio.Event(), []

    async def ask(name: str, urgent: bool = False) -> None:
        async with lim.slot(M, urgent):
            order.append(name)

    tasks = [asyncio.create_task(_hold(lim, ev))]
    await asyncio.sleep(0)
    for name, urgent in (("plan1", False), ("left", False), ("plan2", False), ("label", True)):
        tasks.append(asyncio.create_task(ask(name, urgent)))
        await asyncio.sleep(0)
    ev.set()
    await tasks[0]  # the slot is handed to "label" here
    tasks[2].cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    assert order == ["label", "plan1", "plan2"]
    assert lim._busy[M.id] == 0

    # cancelled in the moment it is granted: the slot goes on, it is not lost
    ev2 = asyncio.Event()
    holder = asyncio.create_task(_hold(lim, ev2))
    await asyncio.sleep(0)
    waiter = asyncio.create_task(ask("gone"))
    await asyncio.sleep(0)
    lim._release(M.id)
    waiter.cancel()
    await asyncio.gather(waiter, return_exceptions=True)
    assert "gone" not in order and lim._busy[M.id] == 0
    lim._busy[M.id] = 1  # the holder still gives its own back
    ev2.set()
    await holder
