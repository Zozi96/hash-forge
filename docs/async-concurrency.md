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

## Why bounding matters

Unbounded async execution of memory-hard KDFs is an availability bug:
each concurrent Argon2 call at the recommended profile holds ~64 MiB,
each Scrypt call ~32 MiB. A login burst — or an attacker — can OOM the
process or destroy p99 latency. The bounded pool fixes that.

```python
from hash_forge import HashManager
from hash_forge.hashers import Argon2Hasher

manager = HashManager(
    Argon2Hasher(time_cost=3, memory_cost=65536),
    max_concurrency=4,     # at most 4 KDF executions at once
    max_memory_mb=256,     # in-flight KDF memory budget
    acquire_timeout=0.25,  # seconds to wait for a slot before failing
)
```

| Parameter | Meaning |
| --- | --- |
| `max_concurrency` | Cap on simultaneous KDF executions. Must be positive. |
| `max_memory_mb` | Budget for estimated in-flight KDF memory; Argon2/Scrypt costs are estimated per operation from the hash's own parameters. Must be positive. |
| `acquire_timeout` | Backpressure: if no slot frees up within this time, the caller gets `TimeoutError` instead of queueing forever. Must be positive. |

All three default to `None`, which preserves the pre-v4 behaviour
(default executor, unbounded). The same limits can be set through the
builder with `.with_pool(max_concurrency=..., max_memory_mb=...,
acquire_timeout=...)`. Call `manager.close()` — or use the manager as
a context manager — to release pool resources.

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
