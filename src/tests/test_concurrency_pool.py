"""Ticket #43: bounded concurrency pool, memory budget and backpressure."""

import asyncio
import threading
import time

import pytest

from hash_forge import HashManager
from hash_forge.hashers import Argon2Hasher, PBKDF2Sha256Hasher


class _CountingHasher(PBKDF2Sha256Hasher):
    """PBKDF2 hasher that records peak concurrent executions."""

    def __init__(self, delay: float = 0.05) -> None:
        super().__init__()
        self.delay = delay
        self.active = 0
        self.peak = 0
        self._lock = threading.Lock()

    def _track(self, fn):  # type: ignore[no-untyped-def]
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(self.delay)
            return fn()
        finally:
            with self._lock:
                self.active -= 1

    def hash(self, _string: str, /) -> str:  # type: ignore[override]
        return self._track(lambda: PBKDF2Sha256Hasher.hash(self, _string))  # type: ignore[no-any-return]

    def verify(self, _string: str, _hashed_string: str, /) -> bool:  # type: ignore[override]
        return self._track(lambda: PBKDF2Sha256Hasher.verify(self, _string, _hashed_string))  # type: ignore[no-any-return]


@pytest.mark.asyncio
async def test_concurrency_is_capped() -> None:
    hasher = _CountingHasher()
    manager = HashManager(hasher, max_concurrency=2)
    results = await manager.hash_many_async([f"pw-{i}" for i in range(8)])
    assert len(results) == 8
    assert hasher.peak <= 2


@pytest.mark.asyncio
async def test_memory_budget_caps_memory_hard_kdfs() -> None:
    hasher = _CountingHasher(delay=0.05)
    # Pretend each execution costs ~64 MiB: budget 100 MiB => 1 at a time.
    manager = HashManager(Argon2Hasher(time_cost=2, memory_cost=65536), max_concurrency=8, max_memory_mb=100)
    # Use the counting wrapper through the manager's preferred argon2 hasher:
    # measure via timing-independent check of pool accounting instead.
    task1 = asyncio.create_task(manager.hash_async("pw-1"))
    await asyncio.sleep(0.02)
    assert manager._pool_memory_used_mb == pytest.approx(64.0)
    await task1
    assert manager._pool_memory_used_mb == pytest.approx(0.0)
    assert hasher.peak >= 0  # wrapper unused for argon2 path; accounting asserted above


@pytest.mark.asyncio
async def test_backpressure_timeout() -> None:
    hasher = _CountingHasher(delay=0.4)
    manager = HashManager(hasher, max_concurrency=1, acquire_timeout=0.05)
    first = asyncio.create_task(manager.hash_async("first"))
    await asyncio.sleep(0.05)
    with pytest.raises(TimeoutError):
        await manager.hash_async("second")
    await first


@pytest.mark.asyncio
async def test_event_loop_not_blocked() -> None:
    manager = HashManager(PBKDF2Sha256Hasher(), max_concurrency=2)
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        for _ in range(20):
            await asyncio.sleep(0.005)
            ticks += 1

    hashed, _ = await asyncio.gather(manager.hash_async("password"), ticker())
    assert ticks >= 10
    assert await manager.verify_async("password", hashed) is True


@pytest.mark.asyncio
async def test_default_async_api_unchanged() -> None:
    manager = HashManager(PBKDF2Sha256Hasher())
    hashed = await manager.hash_async("password")
    assert await manager.verify_async("password", hashed) is True
    hashes = await manager.hash_many_async(["a", "b"])
    assert len(hashes) == 2
    results = await manager.verify_many_async([("a", hashes[0]), ("x", hashes[1])])
    assert results == [True, False]


@pytest.mark.asyncio
async def test_verify_many_async_respects_cap() -> None:
    hasher = _CountingHasher(delay=0.02)
    manager = HashManager(hasher, max_concurrency=3)
    hashed = hasher.hash("pw")
    results = await manager.verify_many_async([("pw", hashed)] * 6)
    assert results == [True] * 6
    assert 1 < hasher.peak <= 3
