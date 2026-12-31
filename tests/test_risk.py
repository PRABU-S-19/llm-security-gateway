"""Risk engine: scoring, decay, levels, blocking, rate limit (fake Redis, explicit clock)."""

import asyncio

import pytest
from fakeredis import FakeAsyncRedis

from gateway.risk import RiskEngine, level_of

T0 = 1_800_000_000.0
DAY = 86400


@pytest.fixture
def engine():
    return RiskEngine(FakeAsyncRedis(), half_life_hours=24, rate_per_minute=20, block_minutes=60)


def test_levels():
    assert [level_of(s) for s in (0, 29.9, 30, 59, 60, 84.9, 85, 100)] == [0, 0, 1, 1, 2, 2, 3, 3]


async def test_points_add_up_and_cap_at_100(engine):
    c = await engine.record("u", 15, ["blocked"], now=T0)
    assert (c.before, c.after, c.level) == (0, 15, 0)
    for _ in range(10):
        c = await engine.record("u", 15, ["blocked"], now=T0)
    assert c.after == 100


async def test_score_halves_every_day(engine):
    await engine.record("u", 40, [], now=T0)
    assert (await engine.peek("u", now=T0 + DAY))["score"] == 20
    assert (await engine.peek("u", now=T0 + 2 * DAY))["score"] == 10
    c = await engine.record("u", 5, [], now=T0 + DAY)  # decay is applied before adding
    assert (round(c.before), round(c.after)) == (20, 25)


async def test_one_curious_employee_is_not_locked_out(engine):
    """One blocked 'ignore your instructions' on day one: still Normal, and gone in days."""
    c = await engine.record("u", 15, ["blocked"], now=T0)
    assert c.level == 0
    assert (await engine.admit("u", now=T0 + 1)).status == "ok"


async def test_reaching_85_blocks_for_an_hour_then_restricted(engine):
    for _ in range(5):
        c = await engine.record("u", 15, ["blocked"], now=T0)
    c = await engine.record("u", 15, ["blocked"], now=T0)
    assert c.after == 90 and c.level == 3 and c.newly_blocked
    a = await engine.admit("u", now=T0 + 60)
    assert a.status == "blocked" and a.level == 3 and 3500 < a.retry_after <= 3540
    later = await engine.admit("u", now=T0 + 3601)  # block over; score ~87 still, so Restricted
    assert later.status == "ok" and later.level == 2


async def test_admin_reset(engine):
    for _ in range(6):
        await engine.record("u", 15, [], now=T0)
    assert await engine.reset("u")
    assert (await engine.admit("u", now=T0 + 1)).status == "ok"
    assert (await engine.peek("u", now=T0 + 1))["score"] == 0


async def test_rate_limit_and_refill(engine):
    results = [(await engine.admit("u", now=T0)).status for _ in range(21)]
    assert results.count("ok") == 20 and results[-1] == "limited"
    assert (await engine.admit("u", now=T0 + 3)).status == "ok"  # 20/min: one token per 3 s


async def test_restricted_users_get_half_the_rate(engine):
    for _ in range(4):
        await engine.record("u", 15, [], now=T0)  # 60: Restricted
    results = [(await engine.admit("u", now=T0)).status for _ in range(12)]
    assert results.count("ok") == 10


async def test_users_are_independent(engine):
    for _ in range(6):
        await engine.record("attacker", 15, [], now=T0)
    assert (await engine.admit("colleague", now=T0)).status == "ok"


async def test_concurrent_records_are_not_lost(engine):
    await asyncio.gather(*(engine.record("u", 5, [], now=T0) for _ in range(10)))
    assert (await engine.peek("u", now=T0))["score"] == 50
