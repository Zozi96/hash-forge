# Benchmark report — hash-forge v5.0 native core

Reproduce with:

```bash
uv run --no-sync python benchmarks/benchmark.py --file-mb 100 --batch 10000
```

Measured locally on Linux x86_64 (Python 3.12.16, release build with
`PyBytes` returns, `PyBackedBytes` zero-copy batch inputs, and
`ResourceLimiter`-bounded `rayon` KDF batching). Absolute numbers vary
by CPU core count and ISA extensions; the methodology (best of N runs,
same-algorithm comparisons) is in `benchmark.py`.

## Digests / streaming / batch (measured 2026-12-22)

| Case | Python / `hashlib` | Native Rust core | Speedup |
| --- | ---: | ---: | ---: |
| Batch hash 10,000 × 4 KiB (`sha256`, loop vs `hash_many_digest` + rayon) | 138.81 ms | **74.24 ms** | ~1.9× |
| Batch hash 10,000 × 4 KiB (`blake2b`, loop vs `hash_many_blake2b` + rayon) | 87.15 ms | **26.04 ms** | ~3.3× |
| Batch hash 10,000 × 4 KiB (`blake3`, `hash_many_digest` + rayon) | — | **11.08 ms** | — |
| Batch verify 10,000 × 4 KiB (`sha256`, loop vs `verify_many_digest` + rayon + `subtle`) | 143.59 ms | **96.73 ms** | ~1.5× |
| Batch verify 10,000 × 4 KiB (`blake3`, `verify_many_digest` + rayon + `subtle`) | — | **10.43 ms** | — |
| 100 MiB file (`sha256`, chunked vs native `hash_file`, GIL released) | 340.64 ms | 703.87 ms | ~0.5× |
| 100 MiB file (`blake2b`, chunked vs native `hash_file_blake2b`, GIL released) | 210.73 ms | 211.20 ms | ~1.0× |
| 100 MiB file (`blake3`, `hash_file` mmap + rayon, GIL released) | — | **16.96 ms** | — |
| Short digests (1 KiB) | ~0.00 ms | ~0.00–0.01 ms | FFI ≈ savings |

> On hosts where OpenSSL uses SHA-NI/assembly, single-stream `hashlib.sha256`
> file hashing can beat the pure-Rust `sha2` crate on one core; `blake3`
> (`mmap` + `rayon`) and `rayon` batch operations remain substantially faster,
> and every Rust path releases the GIL.

## Password KDFs (single hash, measured 2026-12-22)

| Algorithm / parameters | Time |
| --- | ---: |
| Argon2id `t=3, m=65536, p=1` (native) | 248.87 ms |
| BCrypt `rounds=12` (native) | 346.62 ms |
| Scrypt `N=32768, r=8, p=1` (native) | 127.03 ms |
| PBKDF2-SHA256 150k iterations (native) | 131.87 ms |
| PBKDF2-SHA256 150k iterations (`hashlib`, FIPS path) | 125.63 ms |

## Parallel KDF batches (`rayon`, measured 2026-12-22)

| Batch case | Python loop | `HashManager.*_many` (`rayon`) | Speedup |
| --- | ---: | ---: | ---: |
| `pbkdf2_sha256` 16× (150k) `hash_many` | 2206.91 ms | **668.28 ms** | ~3.3× |
| `pbkdf2_sha256` 16× (150k) `verify_many` | 2245.04 ms | **714.18 ms** | ~3.1× |
| `argon2id` 8× (`t=2, m=32768, p=1`) `hash_many` | 799.78 ms | **224.19 ms** | ~3.6× |
| `argon2id` 8× (`t=2, m=32768, p=1`) `verify_many` | 728.21 ms | **250.73 ms** | ~2.9× |
| `scrypt` 8× (`N=16384, r=8, p=1`) `hash_many` | 503.22 ms | **156.90 ms** | ~3.2× |
| `scrypt` 8× (`N=16384, r=8, p=1`) `verify_many` | 461.79 ms | **175.48 ms** | ~2.6× |
| `bcrypt` 8× (`rounds=12`) `hash_many` | 2847.26 ms | **746.01 ms** | ~3.8× |
| `bcrypt` 8× (`rounds=12`) `verify_many` | 2855.78 ms | **720.32 ms** | ~4.0× |

Single KDF timings are dominated by deliberately expensive parameters (they are
the security control, not overhead). Parallel KDF batches honor the unified
`ResourceLimiter` (`max_concurrency`, `max_memory_mb`, `acquire_timeout`) with
cooperative cancellation, while `PasswordHashPolicy.fips()` /
`backend="hashlib"` stays strictly sequential on OS OpenSSL
(`hashlib.pbkdf2_hmac`).

## Unified `ResourceLimiter` (mixed sync + async, measured 2026-12-22)

| Workload | Time | Final active / memory |
| --- | ---: | ---: |
| 4 sync threads + 4 async tasks, Argon2id (`t=2, m=32768, p=1`, `max_concurrency=2, max_memory_mb=128`) | **350.84 ms** | `0` / `0.0 MiB` |

Unified sync, async, multi-event-loop, timeout, exception-release, and
`close()` semantics are verified by `src/tests/test_concurrency_pool.py` and
`src/tests/test_phase3_limiter.py`.
