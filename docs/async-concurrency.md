# Async & bounded concurrency

## Async API

Every core operation has an async counterpart that runs the (blocking,
CPU/memory-heavy) KDF work off the event loop:

```python
hashed = await manager.hash_async(password)
ok = await manager.verify_async(password, hashed)
ok = await manager.verify_or_dummy_async(password, stored_or_none)
needs = await manager.needs_rehash_async(hashed)
hashes = await manager.hash_many_async(passwords)
results = await manager.verify_many_async(pairs)
```

## Unified Rust `ResourceLimiter` (sync, async & multi-loop)

Unbounded execution of memory-hard KDFs is an availability bug: each
concurrent Argon2 call at the recommended profile holds ~64 MiB, each
Scrypt call ~32 MiB. A login burst — or an attacker — can OOM the
process or destroy p99 latency.

Since v4.3, `max_concurrency`, `max_memory_mb`, and `acquire_timeout`
are enforced by a single Rust `ResourceLimiter` shared across:

- synchronous multi-threaded callers (WSGI, background workers, `hash()`, `verify()`, `verify_or_dummy()`),
- `asyncio` callers (`*_async()`), and
- multiple event loops sharing the same `HashManager` instance.

Async callers wait non-blockingly using `try_acquire` and an event-loop
wakeup callback registered strictly outside the Rust mutex, so executor
worker threads never block waiting on permits (avoiding thread-pool
starvation). Sync callers block with the GIL released (`py.detach`).
`rotate()` and `verify_and_update()` release the `verify` permit before
acquiring the `hash` permit, and `needs_rehash()` /
`needs_rehash_async()` remain parse-only (zero slots consumed).

```python
from hash_forge import HashManager
from hash_forge.hashers import Argon2Hasher

manager = HashManager(
    Argon2Hasher(time_cost=3, memory_cost=65536),
    max_concurrency=4,     # at most 4 KDF executions at once (sync + async)
    max_memory_mb=256,     # shared in-flight KDF memory budget
    acquire_timeout=0.25,  # seconds to wait for a slot before failing
)
```

| Parameter | Meaning |
| --- | --- |
| `max_concurrency` | Cap on simultaneous KDF executions across sync and async callers. Must be positive. |
| `max_memory_mb` | Shared budget for estimated in-flight KDF memory; Argon2/Scrypt costs are estimated per operation from the hash's own parameters. If the pool is empty, a single oversized op is admitted rather than deadlocking. Must be positive. |
| `acquire_timeout` | Backpressure: if no slot frees up within this time, the caller gets `TimeoutError` instead of queueing forever. Must be positive. |

All three default to `None`, which preserves the unbounded behaviour
(default executor, zero limiter overhead). The same limits can be set
through the builder with `.with_pool(max_concurrency=...,
max_memory_mb=..., acquire_timeout=...)`. Call `manager.close()` — or
use the manager as a context manager — to shut down the executor pool
and clear async wakeup listeners.

Translate `TimeoutError` at the edge into HTTP 429/503 so overload
fails gracefully instead of taking the process down.

## FastAPI example

`examples/async_fastapi.py` in the repository is a complete auth API
using the bounded configuration above:

```python
@app.post("/register", status_code=status.HTTP_201_CREATED)
async def register(user: UserRegister):
    hashed = await hash_manager.hash_async(user.password)
    ...
```

```bash
pip install fastapi uvicorn pydantic  # your app's deps, not hash-forge's
```
