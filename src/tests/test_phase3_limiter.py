"""Ticket #54: unified Rust ResourceLimiter across sync threads, async, and multiple loops."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from hash_forge import HashManager
from hash_forge.core.protocols import PHasher
from hash_forge.hashers import Argon2Hasher, PBKDF2Sha256Hasher


class _CountingPBKDF2(PBKDF2Sha256Hasher):
    def __init__(self, delay: float = 0.05, fail_on: str | None = None) -> None:
        super().__init__()
        self.delay = delay
        self.fail_on = fail_on
        self.active = 0
        self.peak = 0
        self._lock = threading.Lock()

    def _run(self, label: str, fn):  # type: ignore[no-untyped-def]
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(self.delay)
            if self.fail_on == label:
                raise RuntimeError(f"boom:{label}")
            return fn()
        finally:
            with self._lock:
                self.active -= 1

    def hash(self, _string: str, /) -> str:  # type: ignore[override]
        return self._run(_string, lambda: PBKDF2Sha256Hasher.hash(self, _string))  # type: ignore[no-any-return]

    def verify(self, _string: str, _hashed_string: str, /) -> bool:  # type: ignore[override]
        return self._run(_string, lambda: PBKDF2Sha256Hasher.verify(self, _string, _hashed_string))  # type: ignore[no-any-return]


def test_sync_multithreaded_concurrency_cap() -> None:
    hasher = _CountingPBKDF2(delay=0.04)
    manager = HashManager(hasher, max_concurrency=2)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(manager.hash, [f"pw-{i}" for i in range(8)]))
    assert len(results) == 8
    assert hasher.peak <= 2
    assert manager._pool_active_count == 0
    assert manager._pool_memory_used_mb == pytest.approx(0.0)


def test_sync_memory_budget_caps_argon2() -> None:
    class _TrackingArgon2(Argon2Hasher):
        def __init__(self) -> None:
            super().__init__(time_cost=2, memory_cost=65536, parallelism=1)
            self.active = 0
            self.peak = 0
            self._lock = threading.Lock()

        def hash(self, _string: str, /) -> str:
            with self._lock:
                self.active += 1
                self.peak = max(self.peak, self.active)
            try:
                time.sleep(0.04)
                return super().hash(_string)
            finally:
                with self._lock:
                    self.active -= 1

    hasher = _TrackingArgon2()
    manager = HashManager(hasher, max_concurrency=4, max_memory_mb=100)
    with ThreadPoolExecutor(max_workers=4) as pool:
        hashes = list(pool.map(manager.hash, ["p1", "p2", "p3"]))
    assert len(hashes) == 3
    assert hasher.peak == 1
    assert manager._pool_memory_used_mb == pytest.approx(0.0)


def test_sync_timeout_and_needs_rehash_bypass() -> None:
    hasher = _CountingPBKDF2(delay=0.35)
    stored = hasher.hash("pw")
    manager = HashManager(hasher, max_concurrency=1, acquire_timeout=0.05)

    holder_started = threading.Event()
    orig_hash = hasher.hash

    def spy_hash(s: str) -> str:
        holder_started.set()
        return orig_hash(s)

    hasher.hash = spy_hash  # type: ignore[method-assign]
    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(manager.hash, "hold")
        assert holder_started.wait(timeout=1.0)
        with pytest.raises(TimeoutError, match="backpressure"):
            manager.hash("second")
        assert manager.needs_rehash(stored) is False
        assert fut.result()


@pytest.mark.asyncio
async def test_mixed_sync_and_async_share_budget() -> None:
    hasher = _CountingPBKDF2(delay=0.06)
    manager = HashManager(hasher, max_concurrency=2)

    sync_errors: list[BaseException] = []

    def sync_worker(idx: int) -> None:
        try:
            manager.hash(f"sync-{idx}")
        except BaseException as exc:  # pragma: no cover - asserted empty
            sync_errors.append(exc)

    threads = [threading.Thread(target=sync_worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    async_hashes = await manager.hash_many_async([f"async-{i}" for i in range(4)])
    for t in threads:
        t.join(timeout=5.0)
    assert not sync_errors
    assert len(async_hashes) == 4
    assert hasher.peak <= 2
    assert manager._pool_active_count == 0
    assert manager._pool_memory_used_mb == pytest.approx(0.0)


@pytest.mark.asyncio
async def test_sync_holder_causes_async_timeout_and_vice_versa() -> None:
    hasher = _CountingPBKDF2(delay=0.35)
    manager = HashManager(hasher, max_concurrency=1, acquire_timeout=0.05)

    # 1. Sync holds the sole slot -> async times out without blocking executor threads.
    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(manager.hash, "sync-holder")
        await asyncio.sleep(0.05)
        with pytest.raises(TimeoutError):
            await manager.hash_async("async-waiter")
        fut.result()

    # 2. Async holds the sole slot -> sync times out.
    task = asyncio.create_task(manager.hash_async("async-holder"))
    await asyncio.sleep(0.05)
    with pytest.raises(TimeoutError):
        await asyncio.to_thread(manager.hash, "sync-waiter")
    await task
    manager.close()


@pytest.mark.asyncio
async def test_exception_releases_permit_sync_and_async() -> None:
    hasher = _CountingPBKDF2(delay=0.01, fail_on="bad")
    manager = HashManager(hasher, max_concurrency=1, max_memory_mb=10, acquire_timeout=0.5)

    with pytest.raises(RuntimeError, match="boom:bad"):
        manager.hash("bad")
    assert manager._pool_active_count == 0
    assert manager._pool_memory_used_mb == pytest.approx(0.0)

    with pytest.raises(RuntimeError, match="boom:bad"):
        await manager.hash_async("bad")
    assert manager._pool_active_count == 0
    assert manager._pool_memory_used_mb == pytest.approx(0.0)

    ok_hash = await manager.hash_async("good")
    assert manager.verify("good", ok_hash) is True


def test_multiple_event_loops_share_single_limiter() -> None:
    hasher = _CountingPBKDF2(delay=0.05)
    manager = HashManager(hasher, max_concurrency=2)
    results: list[list[str]] = []
    res_lock = threading.Lock()

    def run_loop(prefix: str) -> None:
        async def _work() -> list[str]:
            return await manager.hash_many_async([f"{prefix}-{i}" for i in range(4)])

        out = asyncio.run(_work())
        with res_lock:
            results.append(out)

    t1 = threading.Thread(target=run_loop, args=("loop1",))
    t2 = threading.Thread(target=run_loop, args=("loop2",))
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)

    assert len(results) == 2
    assert sum(len(r) for r in results) == 8
    assert hasher.peak <= 2
    assert manager._pool_active_count == 0
    assert manager._pool_memory_used_mb == pytest.approx(0.0)
    manager.close()


def test_rotate_verify_and_update_and_custom_dummy_do_not_deadlock() -> None:
    class _CustomHasher(PHasher):
        algorithm = "custom_test"

        def hash(self, string: str) -> str:
            return f"custom_test${string}"

        def verify(self, string: str, hashed_string: str) -> bool:
            return hashed_string == f"custom_test${string}"

        def needs_rehash(self, hashed_string: str) -> bool:
            return True

    old_mgr = HashManager(PBKDF2Sha256Hasher(), max_concurrency=1, acquire_timeout=1.0)
    old_hash = old_mgr.hash("pw")
    assert old_mgr.rotate("pw", old_hash) is not None
    ok, updated = old_mgr.verify_and_update("pw", old_hash)
    assert ok is True and updated is None

    custom_mgr = HashManager(_CustomHasher(), max_concurrency=1, acquire_timeout=1.0)
    assert custom_mgr.verify_or_dummy("pw", None) is False
    ok_c, updated_c = custom_mgr.verify_and_update("pw", "custom_test$pw")
    assert ok_c is True and updated_c == "custom_test$pw"
