# Native APIs: bytes, files and batches

These native APIs exist because the Rust core is genuinely faster than
per-item Python calls: inputs cross the PyO3 boundary once, the GIL is
released during the work, and batches run in parallel with rayon.

```python
from hash_forge import HashManager

manager = HashManager.from_algorithms("blake3")
```

## Binary data — `hash_bytes` / `verify_bytes`

Accepts `bytes` and `memoryview` directly — no UTF-8 `.encode()`
round-trip, so arbitrary binary payloads (including `\x00`) are safe.

```python
digest = manager.hash_bytes(b"\x00\xff binary payload")
assert manager.verify_bytes(memoryview(b"\x00\xff binary payload"), digest)
```

`hash_bytes()` and `verify_bytes()` also enforce rotating peppers
(`$pepper:<id>`) and fail closed after `manager.close()`, matching
`hash()` / `verify()`.

## Files — `hash_file` / `verify_file`

Chunked streaming reads (with mmap + multithreaded BLAKE3 for large
files) keep memory bounded and constant regardless of file size.

```python
file_hash = manager.hash_file("large-file.bin")
assert manager.verify_file("large-file.bin", file_hash)
```

`path` may be a `str` or an `os.PathLike`.

## Batches — `hash_many` / `verify_many`

One native call for the whole batch instead of one call per item.

```python
hashes = manager.hash_many([f"item-{i}" for i in range(10_000)])
results = manager.verify_many([(f"item-{i}", h) for i, h in enumerate(hashes)])
assert results == [True] * 10_000
```

Items may be `str` or `bytes`. Homogeneous batches for all
six built-in password KDFs (`argon2`, `bcrypt`, `bcrypt_sha256`,
`scrypt`, `pbkdf2_sha256`, `pbkdf2_sha1`) also run in parallel with
`rayon`:

- **Bounded by `ResourceLimiter`:** every item acquires a concurrency
  slot and estimated-MiB permit before entering the KDF, honoring
  `max_concurrency`, `max_memory_mb`, and `acquire_timeout` shared with
  concurrent sync and async callers.
- **Cooperative cancellation:** on the first timeout or error, remaining
  queued items stop promptly via an atomic cancellation token and
  blocked waiters are woken outside the mutex.
- **Rotating peppers:** `hash_many` applies the active `PepperRing`
  key inside Rust, and `verify_many` accepts mixed `v1`/`v2`/unpeppered
  hashes in deterministic input order.
- **FIPS guarantee:** `PasswordHashPolicy.fips()` and
  `PBKDF2Sha*Hasher(backend="hashlib")` stay strictly on the sequential
  `hashlib.pbkdf2_hmac` (OS OpenSSL) path and never enter Rust `rayon`.
- **Safe fallbacks:** heterogeneous `verify_many` batches, foreign
  interop hashes, custom `PHasher` subclasses, and monkeypatched
  instances fall back automatically to sequential Python methods.

Async variants (`hash_many_async`, `verify_many_async`) exist and
respect the shared [bounded limiter](async-concurrency.md).

!!! tip "Runnable example"
    `examples/streaming_batch.py` in the repository exercises all three
    APIs end to end, including a 5 MiB temporary file.

See [Benchmarks](benchmarks.md) for measured numbers — including the
honest caveat that for very small inputs the FFI overhead can eat the
gain.
