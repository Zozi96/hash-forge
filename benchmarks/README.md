# Benchmark report — hash-forge v4.0 native core

Reproduce with:

```bash
uv run python benchmarks/benchmark.py --file-mb 100 --batch 10000
```

Measured locally on the development VM (1.5 shared vCPU, Linux x86_64,
Python 3.11, release build). Absolute numbers vary by machine; the
methodology (best of N runs) is in `benchmark.py`.

## Digests / streaming / batch (measured 2026-12-22)

| Case | Python / hashlib | Native Rust core |
| --- | ---: | ---: |
| 100 MiB file, chunked SHA-256 vs BLAKE3 `hash_file` (mmap + rayon) | 127.00 ms | **12.48 ms** (~10x) |
| Batch 10,000 × 4 KiB, Python loop SHA-256 vs `hash_many_digest` (rayon) | 49.25 ms | **35.76 ms** |
| Short digests (1 KiB) | ~0.00 ms | ~0.00 ms (FFI overhead ≈ savings at this size) |

## Password KDFs (single hash, measured 2026-12-22)

| Algorithm / parameters | Native v4.0 |
| --- | ---: |
| Argon2id t=3, m=65536, p=1 | 185.3 ms |
| BCrypt rounds=12 | 458.1 ms |
| Scrypt N=32768, r=8, p=1 | 112.5 ms |
| PBKDF2-SHA256 150k iterations | 33.3 ms |

KDF timings are dominated by the deliberately expensive parameters
(they are the security control, not overhead); v4.0 shows no regression
versus the v3.x packages at equal parameters — the same parameters
produce verifiable, format-identical hashes in both versions (see the
bidirectional vectors in `src/tests/test_native_kdf.py`).

## Concurrency

Bounded-pool behaviour (caps, memory accounting, backpressure) is
covered by `src/tests/test_concurrency_pool.py`; a 64 MiB Argon2
operation under a 100 MiB budget runs one-at-a-time regardless of
`max_concurrency`, and excess callers time out with `TimeoutError`
instead of queueing into an OOM.
