"""Async support for HashManager operations, with a bounded pool.

Ticket #43: when ``max_concurrency`` and/or ``max_memory_mb`` are
configured on the manager, async hash/verify operations run on a
dedicated bounded executor and must first acquire a concurrency slot
and enough of the configured memory budget (estimated from the KDF
parameters). ``acquire_timeout`` adds backpressure: instead of queueing
without bound (and OOM-ing under load), callers get a ``TimeoutError``
they can translate into a 429/503. With no limits configured the
behaviour is exactly the v3.x one (default executor, unbounded).
"""

import asyncio
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, TypeVar

from hash_forge.config.logging import get_logger
from hash_forge.interop import canonical_interop_algorithm, detect_format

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


def _params_from_hash(algorithm: str, hashed_string: str) -> dict[str, int]:
    """Extract cost parameters from a stored hash string (native or PHC), when possible."""
    params: dict[str, int] = {}
    if algorithm == "argon2":
        match = re.search(r"m=(\d+),t=(\d+),p=(\d+)", hashed_string)
        if match:
            params["memory_cost"] = int(match.group(1))
            params["time_cost"] = int(match.group(2))
            params["parallelism"] = int(match.group(3))
    elif algorithm == "scrypt":
        phc_match = re.match(r"^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$", hashed_string)
        if phc_match:
            ln = int(phc_match.group(1))
            if ln <= 30:
                params["work_factor"] = 2**ln
                params["block_size"] = int(phc_match.group(2))
                params["parallelism"] = int(phc_match.group(3))
            return params
        parts = hashed_string.split("$")
        if len(parts) == 6:
            try:
                params["work_factor"] = int(parts[1])
                params["block_size"] = int(parts[3])
                params["parallelism"] = int(parts[4])
            except ValueError:
                return {}
    return params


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


class AsyncHashMixin:
    """Mixin to add async support to HashManager.

    Expects the mixing class to provide ``hash``, ``verify``,
    ``needs_rehash``, ``preferred_hasher`` and optionally the pool
    configuration attributes ``max_concurrency``, ``max_memory_mb`` and
    ``acquire_timeout`` (see HashManager).
    """

    if TYPE_CHECKING:
        preferred_hasher: "PHasher"
        max_concurrency: int | None
        max_memory_mb: int | None
        acquire_timeout: float | None

        def hash(self, string: str) -> str: ...
        def verify(self, string: str, hashed_string: str) -> bool: ...
        def verify_or_dummy(self, string: str, hashed_string: str | None) -> bool: ...
        def needs_rehash(self, hashed_string: str) -> bool: ...
        def _get_hasher_by_hash(self, hashed_string: str) -> "PHasher | None": ...
        @staticmethod
        def _split_pepper_suffix(hashed_string: str) -> tuple[str, str | None]: ...

    _pool_loop: asyncio.AbstractEventLoop | None
    _pool_executor: ThreadPoolExecutor | None
    _pool_semaphore: asyncio.Semaphore | None
    _pool_memory_used_mb: float
    _pool_memory_cond: asyncio.Condition | None

    def _init_pool_state(self) -> None:
        """Initialise per-instance pool state (never share mutable defaults on the class)."""
        self._pool_loop = None
        self._pool_executor = None
        self._pool_semaphore = None
        self._pool_memory_used_mb = 0.0
        self._pool_memory_cond = None

    def _pool_limits(self) -> tuple[int | None, int | None, float | None]:
        return (
            getattr(self, "max_concurrency", None),
            getattr(self, "max_memory_mb", None),
            getattr(self, "acquire_timeout", None),
        )

    def _ensure_pool(self) -> None:
        """Create (or recreate, per event loop) the bounded pool state."""
        loop = asyncio.get_running_loop()
        if getattr(self, "_pool_loop", None) is loop and getattr(self, "_pool_memory_cond", None) is not None:
            return
        previous_executor = getattr(self, "_pool_executor", None)
        if previous_executor is not None:
            previous_executor.shutdown(wait=False)
        max_concurrency, _, _ = self._pool_limits()
        self._pool_loop = loop
        self._pool_semaphore = asyncio.Semaphore(max_concurrency) if max_concurrency else None
        self._pool_memory_used_mb = 0.0
        self._pool_memory_cond = asyncio.Condition()
        if max_concurrency:
            self._pool_executor = ThreadPoolExecutor(
                max_workers=max_concurrency, thread_name_prefix="hash-forge"
            )
        else:
            self._pool_executor = None

    def close(self) -> None:
        """Shut down the dedicated executor pool (if any) and reset pool state."""
        executor = getattr(self, "_pool_executor", None)
        if executor is not None:
            executor.shutdown(wait=False)
        self._init_pool_state()

    def _estimate_mb(self, hashed_string: str | None = None) -> float:
        if hashed_string is not None:
            split_pepper = getattr(self, "_split_pepper_suffix", None)
            base_hash = split_pepper(hashed_string)[0] if callable(split_pepper) else hashed_string
            foreign_fmt = detect_format(base_hash)
            if foreign_fmt is not None:
                algorithm = canonical_interop_algorithm(foreign_fmt, base_hash)
                params = _params_from_hash(algorithm, base_hash)
                return estimate_kdf_memory_mb(algorithm, params)
            get_hasher = getattr(self, "_get_hasher_by_hash", None)
            hasher = get_hasher(base_hash) if callable(get_hasher) else None
            if hasher is not None:
                algorithm = hasher.algorithm
                params = {**_params_from_hasher(hasher), **_params_from_hash(algorithm, base_hash)}
                return estimate_kdf_memory_mb(algorithm, params)
            return 1.0
        algorithm = self.preferred_hasher.algorithm
        params = _params_from_hasher(self.preferred_hasher)
        return estimate_kdf_memory_mb(algorithm, params)

    async def _acquire(self, est_mb: float) -> None:
        """Acquire a concurrency slot + memory budget (with backpressure)."""
        _, max_memory_mb, acquire_timeout = self._pool_limits()
        self._ensure_pool()
        semaphore = self._pool_semaphore
        condition = self._pool_memory_cond
        assert condition is not None

        async def _take() -> None:
            if semaphore is not None:
                await semaphore.acquire()
            try:
                if max_memory_mb is not None:
                    async with condition:
                        while (
                            self._pool_memory_used_mb > 0
                            and self._pool_memory_used_mb + est_mb > max_memory_mb
                        ):
                            await condition.wait()
                        self._pool_memory_used_mb += est_mb
                else:
                    self._pool_memory_used_mb += est_mb
            except BaseException:
                if semaphore is not None:
                    semaphore.release()
                raise

        if acquire_timeout is not None:
            try:
                await asyncio.wait_for(_take(), timeout=acquire_timeout)
            except TimeoutError:
                raise TimeoutError(
                    "hash-forge backpressure: timed out acquiring a hashing slot "
                    f"(>{acquire_timeout}s); reject or retry the request"
                ) from None
        else:
            await _take()

    async def _release(self, est_mb: float) -> None:
        _, max_memory_mb, _ = self._pool_limits()
        condition = self._pool_memory_cond
        if condition is not None and max_memory_mb is not None:
            async with condition:
                self._pool_memory_used_mb = max(0.0, self._pool_memory_used_mb - est_mb)
                condition.notify_all()
        else:
            self._pool_memory_used_mb = max(0.0, self._pool_memory_used_mb - est_mb)
        if self._pool_semaphore is not None:
            self._pool_semaphore.release()

    async def _run_bounded(
        self, func: Callable[..., T], *args: Any, hashed_string: str | None = None
    ) -> T:
        """Run ``func`` in an executor, bounded by the configured pool."""
        loop = asyncio.get_running_loop()
        max_concurrency, max_memory_mb, _ = self._pool_limits()
        if max_concurrency is None and max_memory_mb is None:
            return await loop.run_in_executor(None, func, *args)
        est_mb = self._estimate_mb(hashed_string)
        await self._acquire(est_mb)
        try:
            self._ensure_pool()
            return await loop.run_in_executor(self._pool_executor, func, *args)
        finally:
            await self._release(est_mb)

    async def hash_async(self, string: str) -> str:
        """Asynchronously hash a string using the preferred hasher."""
        logger.debug("Async hashing with %s", self.preferred_hasher.algorithm)
        return await self._run_bounded(self.hash, string)

    async def verify_async(self, string: str, hashed_string: str) -> bool:
        """Asynchronously verify if a string matches a hashed string."""
        logger.debug("Async verification")
        return await self._run_bounded(self.verify, string, hashed_string, hashed_string=hashed_string)

    async def verify_or_dummy_async(self, string: str, hashed_string: str | None) -> bool:
        """Async verify_or_dummy: full dummy verification work on None."""
        result = await self._run_bounded(
            self.verify_or_dummy, string, hashed_string, hashed_string=hashed_string
        )
        return bool(result)

    async def needs_rehash_async(self, hashed_string: str) -> bool:
        """Asynchronously check if a hashed string needs to be rehashed (parse-only, no KDF slot)."""
        loop = asyncio.get_running_loop()
        logger.debug("Async rehash check")
        return await loop.run_in_executor(None, self.needs_rehash, hashed_string)

    async def hash_many_async(self, strings: list[str]) -> list[str]:
        """Asynchronously hash multiple strings (bounded by the pool)."""
        logger.info("Async hashing %s strings concurrently", len(strings))
        tasks = [self.hash_async(s) for s in strings]
        return await asyncio.gather(*tasks)

    async def verify_many_async(self, pairs: list[tuple[str, str]]) -> list[bool]:
        """Asynchronously verify multiple pairs (bounded by the pool)."""
        logger.info("Async verifying %s pairs concurrently", len(pairs))
        tasks = [self.verify_async(string, hashed) for string, hashed in pairs]
        return await asyncio.gather(*tasks)
