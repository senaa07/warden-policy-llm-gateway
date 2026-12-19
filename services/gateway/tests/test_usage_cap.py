import fakeredis.aioredis
import pytest
from warden_gateway.errors import GatewayError
from warden_gateway.usage_cap import UsageCap


async def test_usage_cap_window_expiry_and_daily_tokens() -> None:
    # was test_51st_call_in_window_rejected
    r = fakeredis.aioredis.FakeRedis()
    cap = UsageCap(r, 50, 10**9)
    for _ in range(50):
        await cap.check()
        await cap.record(1)
    with pytest.raises(GatewayError) as e:
        await cap.check()
    assert (e.value.status, e.value.code) == (429, "BUDGET_EXCEEDED")

    # was test_old_call_not_counted
    r = fakeredis.aioredis.FakeRedis()
    cap = UsageCap(r, 1, 10**9)
    await r.zadd("warden:claude:calls", {"old": 1.0})  # epoch 1970
    await cap.check()

    # was test_daily_tokens_exceeded
    r = fakeredis.aioredis.FakeRedis()
    cap = UsageCap(r, 50, 100)
    await cap.check()
    await cap.record(100)
    with pytest.raises(GatewayError) as e:
        await cap.check()
    assert e.value.code == "BUDGET_EXCEEDED"
    keys = [k async for k in r.scan_iter("warden:claude:tokens:*")]
    assert len(keys) == 1
    assert 0 < await r.ttl(keys[0]) <= 48 * 3600


async def test_cache_tokens_count_writes_full_and_reads_a_tenth_rounded_up() -> None:
    r = fakeredis.aioredis.FakeRedis()
    cap = UsageCap(r, 50, 10**9)
    await cap.record(5, cache_write=100, cache_read=11)
    [key] = [k async for k in r.scan_iter("warden:claude:tokens:*")]
    assert int(await r.get(key)) == 5 + 100 + 2
