import asyncio

from hongrecon.runner import PrioritySem
from hongrecon.ui import sanitize


def test_priority_semaphore_wakes_lowest_number_first():
    async def scenario():
        sem = PrioritySem(1)
        order = []

        async def worker(name, prio):
            async with sem.slot(prio):
                order.append(name)

        async with sem.slot(0):
            tasks = [asyncio.create_task(worker("low", 9)),
                     asyncio.create_task(worker("high", 1)),
                     asyncio.create_task(worker("mid", 5))]
            await asyncio.sleep(0.01)
        await asyncio.gather(*tasks)
        return order

    assert asyncio.run(scenario()) == ["high", "mid", "low"]


def test_priority_semaphore_respects_capacity():
    async def scenario():
        sem = PrioritySem(2)
        active, peak = 0, 0

        async def worker():
            nonlocal active, peak
            async with sem.slot(5):
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.01)
                active -= 1

        await asyncio.gather(*(worker() for _ in range(8)))
        return peak

    assert asyncio.run(scenario()) == 2


def test_cancelled_waiter_does_not_leak_a_slot():
    async def scenario():
        sem = PrioritySem(1)
        async with sem.slot(0):
            waiter = asyncio.create_task(sem._acquire(5))
            await asyncio.sleep(0.01)
            waiter.cancel()
            await asyncio.gather(waiter, return_exceptions=True)
        async with sem.slot(1):   # must be acquirable again
            return True

    assert asyncio.run(scenario())


def test_sanitize_strips_escape_sequences():
    assert sanitize("ok\x1b[31mred\x00\x07") == "ok[31mred"
    assert len(sanitize("a" * 1000, limit=50)) == 50
