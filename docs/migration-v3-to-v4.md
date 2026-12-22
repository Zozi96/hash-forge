# Migrating from hash-forge v3.x to v4.0

## Summary

v4.0 replaces every external Python dependency with a native Rust core
(`hash_forge._native`, PyO3/maturin, abi3-py311). **All v3.x hash formats
are byte-for-byte compatible**: hashes created with v3.x verify in v4.0
and vice versa (covered by bidirectional test vectors in
`src/tests/test_native_digests.py` and `src/tests/test_native_kdf.py`).

## What you need to change

**Nothing, in the common case.**

- `pip install hash-forge` now installs every algorithm out of the box.
  There are no extras to select.
- Existing extras keep working as empty no-ops, so old requirements
  such as `hash-forge[argon2,bcrypt,crypto,blake3]` install fine.
- The public Python API (`HashManager`, `HashManagerBuilder`,
  `PasswordHashPolicy`, `HashForgeConfig`, async methods) is unchanged.

## What changed under the hood

| Area | v3.x | v4.0 |
| --- | --- | --- |
| bcrypt / argon2 / scrypt / PBKDF2 | `bcrypt`, `argon2-cffi`, `hashlib` | Rust crates `bcrypt`, `argon2`, `scrypt`, `pbkdf2` |
| BLAKE3 / RIPEMD-160 / Whirlpool(SHA-512) | `blake3`, `pycryptodome` | Rust crates `blake3`, `ripemd`, `sha2` |
| BLAKE2b / SHA-3 | `hashlib` | Rust crates `blake2`, `sha3` |
| FIPS PBKDF2 | `hashlib.pbkdf2_hmac` | **unchanged** — `PasswordHashPolicy.fips()` still uses OS OpenSSL via `hashlib.pbkdf2_hmac` (new explicit `backend="hashlib"` on the PBKDF2 hashers) |
| Distribution | pure-Python wheel | one abi3 wheel per OS/arch (Python 3.11+): manylinux & musllinux x86_64/aarch64, macOS x86_64/arm64, Windows x64/arm64, plus sdist |

## New capabilities (opt-in)

- `hash_bytes` / `verify_bytes` (bytes & memoryview, no UTF-8 encode),
  `hash_file` / `verify_file` (chunked/mmap streaming, bounded memory),
  `hash_many` / `verify_many` (single-call parallel rayon batches).
- Bounded async pool: `HashManager(..., max_concurrency=..., max_memory_mb=..., acquire_timeout=...)`.
- Foreign-format migration: PHC, Passlib and Django hashes verify and
  rotate via `verify_and_update()`.
- `verify_or_dummy()` for timing-safe login endpoints.
- Rotating peppers: `HashManager(..., pepper=..., pepper_id=..., previous_peppers={...})`.
- `PasswordHashPolicy.calibrate(target_ms, algorithm=...)` for
  Argon2id, Scrypt and BCrypt as well as PBKDF2.

## Notes

- Building from the sdist requires a stable Rust toolchain; prebuilt
  wheels are the normal install path.
- The deprecated Whirlpool hasher remains SHA-512-backed exactly as in
  v3.x (same format, same deprecation warning and opt-in flags).
- `BCryptHasher` rejects passwords longer than 72 bytes (matching `bcrypt==5.0.0`
  parity instead of silently truncating); use `BCryptSha256Hasher` for
  arbitrary-length passwords.
- `Argon2Hasher` and interop verifiers enforce DoS cost bounds on stored hashes
  (`max_memory_cost`, `max_time_cost`, `max_parallelism`, PBKDF2 iteration cap).
- Spanish README translation (PR #36) is unaffected by this guide.
