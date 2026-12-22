# Benchmark report — hash-forge v4.0 native core

Reproduce with:

```bash
uv run python benchmarks/benchmark.py --file-mb 100 --batch 10000
```

Measured locally on Linux x86_64 (Python 3.12.16, release build with
`PyBytes` returns and `PyBackedBytes` zero-copy batch inputs). Absolute
numbers vary by CPU core count and ISA extensions; the methodology (best
of N runs, same-algorithm comparisons) is in `benchmark.py`.

## Digests / streaming / batch (measured 2026-12-22)

| Case | Python / `hashlib` | Native Rust core | Speedup |
| --- | ---: | ---: | ---: |
| Batch hash 10,000 × 4 KiB (`sha256`, loop vs `hash_many_digest` + rayon) | 37.86 ms | **10.89 ms** | ~3.5× |
| Batch hash 10,000 × 4 KiB (`blake2b`, loop vs `hash_many_blake2b` + rayon) | 51.21 ms | **15.47 ms** | ~3.3× |
| Batch hash 10,000 × 4 KiB (`blake3`, `hash_many_digest` + rayon) | — | **8.42 ms** | — |
| Batch verify 10,000 × 4 KiB (`sha256`, loop vs `verify_many_digest` + rayon + `subtle`) | 33.37 ms | **12.71 ms** | ~2.6× |
| Batch verify 10,000 × 4 KiB (`blake3`, `verify_many_digest` + rayon + `subtle`) | — | **8.15 ms** | — |
| 100 MiB file (`sha256`, chunked vs native `hash_file`, GIL released) | 83.15 ms | **81.86 ms** | ~1.0× |
| 100 MiB file (`blake2b`, chunked vs native `hash_file_blake2b`, GIL released) | 156.27 ms | **134.65 ms** | ~1.2× |
| 100 MiB file (`blake3`, `hash_file` mmap + rayon, GIL released) | — | **24.07 ms** | — |
| Short digests (1 KiB) | ~0.00 ms | ~0.00 ms | FFI ≈ savings |

> Returning real Python `bytes` (`PyBytes`) and accepting zero-copy `PyBackedBytes`
> instead of `Vec<Vec<u8>>` (`list[int]`) cut the 10k × 4 KiB BLAKE3 batch from
> 35.76 ms down to **8.42 ms** (~4.2× faster).

## Password KDFs (single hash, measured 2026-12-22)

| Algorithm / parameters | Time |
| --- | ---: |
| Argon2id `t=3, m=65536, p=1` (native) | 179.61 ms |
| BCrypt `rounds=12` (native) | 337.87 ms |
| Scrypt `N=32768, r=8, p=1` (native) | 102.11 ms |
| PBKDF2-SHA256 150k iterations (native) | 20.17 ms |
| PBKDF2-SHA256 150k iterations (`hashlib`, FIPS path) | 35.88 ms |

KDF timings are dominated by the deliberately expensive parameters (they are
the security control, not overhead); v4.0 formats match v3.x byte for byte
(see bidirectional vectors in `src/tests/test_native_kdf.py`).

## Concurrency

Bounded-pool behaviour (`max_concurrency`, `max_memory_mb` with or without
`max_concurrency`, algorithm-aware memory estimation, parse-only
`needs_rehash_async`, `acquire_timeout` backpressure, and `close()`) is
covered by `src/tests/test_concurrency_pool.py`.
