"""Async support for HashManager operations, backed by a unified Rust ResourceLimiter.

Tickets #43 / #54: when ``max_concurrency`` and/or ``max_memory_mb`` are
configured on the manager, sync multi-threaded calls and ``*_async`` calls
across all event loops share a single Rust ``NativeResourceLimiter``.
Async callers wait non-blockingly via ``try_acquire`` and an event-loop
wakeup callback registered outside the Rust mutex (so executor threads
never block waiting on permits). With no limits configured the behaviour
is unbounded (default executor, zero limiter overhead).
"""

import asyncio
import contextlib
import threading
import weakref
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, TypeVar

from hash_forge.config.logging import get_logger
from hash_forge.native import NativeBudgetPermit, NativeResourceLimiter, estimate_hash_memory_mb

if TYPE_CHECKING:
    from hash_forge.core.protocols import PHasher

logger = get_logger("async_manager")

T = TypeVar("T")


def estimate_kdf_memory_mb(algorithm: str, params: dict[str, int]) -> float:
    """Estimate peak memory (MiB) of one KDF execution."""
    if algorithm == "argon2":
        return params.get("memory_cost", 65536) / 1024.0
    if algorithm == "scrypt":
        n = params.get("work_factor", 32768)
        r = params.get("block_size", 8)
        p = params.get("parallelism", 1)
        return (128 * n * r * p) / (1024 * 1024)
    return 1.0


def _params_from_hasher(hasher: "PHasher") -> dict[str, int]:
    params: dict[str, int] = {}
    for attr, key in (
        ("memory_cost", "memory_cost"),
        ("time_cost", "time_cost"),
        ("parallelism", "parallelism"),
        ("work_factor", "work_factor"),
        ("block_size", "block_size"),
    ):
        value = getattr(hasher, attr, None)
        if isinstance(value, int):
            params[key] = value
    return params


class _LoopWaiter:
    """Per-event-loop wake handle swapped strictly on the loop thread."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop] = weakref.ref(loop)
        self.event: asyncio.Event = asyncio.Event()

    def wake_on_loop(self) -> None:
        old = self.event
        self.event = asyncio.Event()
        old.set()

    def notify_from_any_thread(self) -> None:
        loop = self._loop_ref()
        if loop is None or loop.is_closed():
            return
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(self.wake_on_loop)


class AsyncHashMixin:
    """Mixin to add async support to HashManager.

    Expects the mixing class to provide ``_hash_unlocked``,
    ``_verify_unlocked``, ``_verify_or_dummy_unlocked``, ``needs_rehash``,
    ``preferred_hasher`` and optionally ``max_concurrency``,
    ``max_memory_mb`` and ``acquire_timeout`` (see HashManager).
    """

    if TYPE_CHECKING:
        preferred_hasher: "PHasher"
        max_concurrency: int | None
        max_memory_mb: int | None
        acquire_timeout: float | None

        def _hash_unlocked(self, string: str) -> str: ...
        def _verify_unlocked(self, string: str, hashed_string: str) -> bool: ...
        def _verify_or_dummy_unlocked(self, string: str, hashed_string: str | None) -> bool: ...
        def needs_rehash(self, hashed_string: str) -> bool: ...
        def _get_hasher_by_hash(self, hashed_string: str) -> "PHasher | None": ...
        @staticmethod
        def _split_pepper_suffix(hashed_string: str) -> tuple[str, str | None]: ...

    _limiter: NativeResourceLimiter | None
    _pool_executor: ThreadPoolExecutor | None
    _pool_lock: threading.Lock
    _loop_waiters: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _LoopWaiter]

    def _init_pool_state(self) -> None:
        """Initialise per-instance limiter and pool state."""
        max_concurrency, max_memory_mb, _ = self._pool_limits()
        self._limiter = (
            NativeResourceLimiter(max_concurrency=max_concurrency, max_memory_mb=max_memory_mb)
            if max_concurrency is not None or max_memory_mb is not None
            else None
        )
        self._pool_executor = None
        self._pool_lock = threading.Lock()
        self._loop_waiters = weakref.WeakKeyDictionary()

    @property
    def _pool_memory_used_mb(self) -> float:
        """Current estimated in-flight memory (MiB) tracked by the Rust limiter."""
        limiter = getattr(self, "_limiter", None)
        return float(limiter.memory_used_mb) if limiter is not None else 0.0

    @property
    def _pool_active_count(self) -> int:
        """Current in-flight operation count tracked by the Rust limiter."""
        limiter = getattr(self, "_limiter", None)
        return int(limiter.active_count) if limiter is not None else 0

    def _pool_limits(self) -> tuple[int | None, int | None, float | None]:
        return (
            getattr(self, "max_concurrency", None),
            getattr(self, "max_memory_mb", None),
            getattr(self, "acquire_timeout", None),
        )

    def _ensure_executor(self) -> ThreadPoolExecutor | None:
        """Lazily create the shared bounded executor across all event loops."""
        max_concurrency, _, _ = self._pool_limits()
        if not max_concurrency:
            return None
        with self._pool_lock:
            if self._pool_executor is None:
                self._pool_executor = ThreadPoolExecutor(
                    max_workers=max_concurrency, thread_name_prefix="hash-forge"
                )
            return self._pool_executor

    def _get_loop_waiter(self, loop: asyncio.AbstractEventLoop) -> _LoopWaiter:
        """Return (or register) a weakref-backed wake listener for ``loop``."""
        limiter = self._limiter
        assert limiter is not None
        with self._pool_lock:
            existing = self._loop_waiters.get(loop)
            if existing is not None:
                return existing
            waiter = _LoopWaiter(loop)
            wref = weakref.ref(waiter)

            def _on_release() -> None:
                target = wref()
                if target is not None:
                    target.notify_from_any_thread()

            listener_id = limiter.register_listener(_on_release)
            weakref.finalize(waiter, limiter.unregister_listener, listener_id)
            self._loop_waiters[loop] = waiter
            return waiter

    def close(self) -> None:
        """Shut down the dedicated executor pool (if any) and clear async listeners."""
        with self._pool_lock:
            executor = self._pool_executor
            self._pool_executor = None
            self._loop_waiters.clear()
        if executor is not None:
            executor.shutdown(wait=False)
        if self._limiter is not None:
            self._limiter.clear_listeners()

    def _estimate_mb(self, hashed_string: str | None = None) -> float:
        if hashed_string is not None:
            estimated = estimate_hash_memory_mb(hashed_string)
            if estimated is not None:
                return estimated
            return 1.0
        algorithm = self.preferred_hasher.algorithm
        params = _params_from_hasher(self.preferred_hasher)
        return estimate_kdf_memory_mb(algorithm, params)

    async def _acquire_async(self, est_mb: float) -> NativeBudgetPermit:
        """Wait non-blockingly for a permit from the shared Rust ResourceLimiter."""
        _, _, acquire_timeout = self._pool_limits()
        limiter = self._limiter
        assert limiter is not None
        waiter = self._get_loop_waiter(asyncio.get_running_loop())

        async def _take() -> NativeBudgetPermit:
            while True:
                # Capture the event before try_acquire so releases racing between
                # try_acquire returning None and await cannot drop the wakeup.
                wait_event = waiter.event
                permit = limiter.try_acquire(est_mb)
                if permit is not None:
                    return permit
                await wait_event.wait()

        if acquire_timeout is not None:
            try:
                return await asyncio.wait_for(_take(), timeout=acquire_timeout)
            except TimeoutError:
                raise TimeoutError(
                    "hash-forge backpressure: timed out acquiring a hashing slot "
                    f"(>{acquire_timeout}s); reject or retry the request"
                ) from None
        return await _take()

    async def _run_bounded(
        self, func: Callable[..., T], *args: Any, hashed_string: str | None = None
    ) -> T:
        """Run ``func`` in an executor after acquiring a permit without blocking workers."""
        loop = asyncio.get_running_loop()
        if self._limiter is None:
            return await loop.run_in_executor(None, func, *args)
        est_mb = self._estimate_mb(hashed_string)
        permit = await self._acquire_async(est_mb)
        executor = self._ensure_executor()
        gate = threading.Lock()
        claimed = False

        def _run_with_permit() -> T:
            nonlocal claimed
            with gate:
                if claimed:
                    return None  # type: ignore[return-value]
                claimed = True
            with permit:
                return func(*args)

        try:
            return await loop.run_in_executor(executor, _run_with_permit)
        except BaseException:
            with gate:
                if not claimed:
                    claimed = True
                    permit.release()
            raise

    async def hash_async(self, string: str) -> str:
        """Asynchronously hash a string using the preferred hasher."""
        logger.debug("Async hashing with %s", self.preferred_hasher.algorithm)
        return await self._run_bounded(self._hash_unlocked, string)

    async def verify_async(self, string: str, hashed_string: str) -> bool:
        """Asynchronously verify if a string matches a hashed string."""
        logger.debug("Async verification")
        return await self._run_bounded(
            self._verify_unlocked, string, hashed_string, hashed_string=hashed_string
        )

    async def verify_or_dummy_async(self, string: str, hashed_string: str | None) -> bool:
        """Async verify_or_dummy: full dummy verification work on None."""
        result = await self._run_bounded(
            self._verify_or_dummy_unlocked, string, hashed_string, hashed_string=hashed_string
        )
        return bool(result)

    async def needs_rehash_async(self, hashed_string: str) -> bool:
        """Asynchronously check if a hashed string needs to be rehashed (parse-only, no KDF slot)."""
        loop = asyncio.get_running_loop()
        logger.debug("Async rehash check")
        return await loop.run_in_executor(None, self.needs_rehash, hashed_string)

    async def hash_many_async(self, strings: list[str]) -> list[str]:
        """Asynchronously hash multiple strings (bounded by the shared limiter)."""
        logger.info("Async hashing %s strings concurrently", len(strings))
        tasks = [self.hash_async(s) for s in strings]
        return await asyncio.gather(*tasks)

    async def verify_many_async(self, pairs: list[tuple[str, str]]) -> list[bool]:
        """Asynchronously verify multiple pairs (bounded by the shared limiter)."""
        logger.info("Async verifying %s pairs concurrently", len(pairs))
        tasks = [self.verify_async(string, hashed) for string, hashed in pairs]
        return await asyncio.gather(*tasks)
