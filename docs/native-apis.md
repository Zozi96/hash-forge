# Native APIs: bytes, files and batches

These v4.0 APIs exist because the Rust core is genuinely faster than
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

Items may be `str` or `bytes`. Async variants (`hash_many_async`,
`verify_many_async`) exist and respect the
[bounded pool](async-concurrency.md).

!!! tip "Runnable example"
    `examples/streaming_batch.py` in the repository exercises all three
    APIs end to end, including a 5 MiB temporary file.

See [Benchmarks](benchmarks.md) for measured numbers — including the
honest caveat that for very small inputs the FFI overhead can eat the
gain.
