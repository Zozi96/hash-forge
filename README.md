<p align="center">
  <img alt="Hash Forge logo" src="https://raw.githubusercontent.com/Zozi96/hash-forge/main/docs/assets/logo.svg" width="120" height="120">
</p>

# Hash Forge

**Secure hashing for Python, forged in Rust — zero external runtime dependencies.**

[![PyPI version](https://badge.fury.io/py/hash-forge.svg)](https://pypi.org/project/hash-forge/) ![Build Status](https://github.com/Zozi96/hash-forge/actions/workflows/unittest.yml/badge.svg) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT) [![Python Versions](https://img.shields.io/pypi/pyversions/hash-forge.svg)](https://pypi.org/project/hash-forge/) [![Downloads](https://pepy.tech/badge/hash-forge)](https://pepy.tech/project/hash-forge)

📖 **[Documentation](https://zozi96.github.io/hash-forge/)** — full guide, algorithm reference, benchmarks, and API docs.

Hash Forge simplifies hashing and verifying passwords and data in Python.
One manager handles every algorithm, enforces safe minimum parameters, and
detects stored hashes that need upgrading — no external packages to install.

## Features

- **11 algorithms**: Argon2id, BCrypt, BCrypt-SHA256, Scrypt, PBKDF2-SHA256/SHA1,
  BLAKE3, BLAKE2, SHA3-256/512, and legacy RIPEMD-160 verification.
- **Native Rust core**: every algorithm is implemented with audited Rust crates
  (PyO3/maturin) — **zero external Python runtime dependencies**.
- **Binary, file & batch APIs**: `hash_bytes`/`verify_bytes` without encoding
  allocations, `hash_file`/`verify_file` with bounded-memory streaming, and
  parallel `hash_many`/`verify_many` batches (rayon, GIL released) for digests
  and all six built-in password KDFs.
- **Unified sync & async limiter**: `hash()`, `verify()`, `hash_async()`,
  `verify_async()`, and batch methods share one Rust `ResourceLimiter` capped
  by `max_concurrency` / `max_memory_mb` / `acquire_timeout`, so memory-hard
  KDFs cannot exhaust workers under load.
- **Password policies**: `PasswordHashPolicy` profiles (`recommended()`,
  `fips()`, `legacy_compat()`), hardware `calibrate()`, and `inspect()` /
  `needs_rehash()` metadata for any stored hash.
- **Upgrade on login**: `verify_and_update()` and `rotate()` re-hash with the
  preferred algorithm/parameters the next time a user signs in.
- **Passlib successor interop**: verify and auto-migrate PHC, Passlib, and
  Django hash strings; `verify_or_dummy()` for timing-safe logins; strictly
  encapsulated rotating `pepper` support (`Zeroizing<Vec<u8>>` in Rust).
- **Builder & configuration**: fluent `HashManager.builder()`, plus
  `HashForgeConfig` from environment variables, JSON, or code.
- **Type-safe API**: `AlgorithmType` literals for IDE autocomplete and full
  type hints across the public API.

## Installation

```bash
pip install hash-forge
```

Every algorithm ships in the wheel — there are no extras to choose (empty v3/v4
compatibility extras were removed in v5.0.0). Prebuilt abi3 wheels (Python
3.11+) cover manylinux and musllinux (x86_64, aarch64), macOS (x86_64, arm64),
and Windows (x64, arm64); building from the sdist requires a stable Rust
toolchain. Upgrading? See the
[v4 → v5 migration guide](https://zozi96.github.io/hash-forge/migration-v4-to-v5/)
(or [v3 → v4](https://zozi96.github.io/hash-forge/migration-v3-to-v4/)).

## Quick Start

```python
from hash_forge import HashManager

hash_manager = HashManager.from_algorithms("pbkdf2_sha256")

hashed = hash_manager.hash("my_secure_password")
is_valid = hash_manager.verify("my_secure_password", hashed)  # True
needs_update = hash_manager.needs_rehash(hashed)              # False
```

### Native APIs

```python
from hash_forge import HashManager

manager = HashManager.from_algorithms("blake3")
manager.hash_bytes(b"\x00 binary")                      # bytes / memoryview, no encoding
manager.hash_file("large-file.bin")                     # streaming, bounded memory
manager.hash_many([f"item-{i}" for i in range(10_000)])  # one parallel native batch

auth = HashManager.from_algorithms("argon2")
auth.verify_or_dummy(password, stored_hash_or_none)     # timing-safe login
ok, new_hash = auth.verify_and_update(password, "$2b$12$...")  # PHC/Passlib/Django migration
```

More in [`examples/`](https://github.com/Zozi96/hash-forge/tree/main/examples): `basic_usage.py`, `builder_pattern.py`,
`streaming_batch.py`, `passlib_migration.py`, `rotating_pepper.py`, and
`async_fastapi.py`.

## Algorithms

| Identifier | Category |
| --- | --- |
| `argon2` | password |
| `bcrypt` | password |
| `bcrypt_sha256` | password |
| `scrypt` | password |
| `pbkdf2_sha256` | password |
| `pbkdf2_sha1` | legacy |
| `blake3` | digest |
| `blake2` | digest |
| `sha3_256` | digest |
| `sha3_512` | digest |
| `ripemd160` | legacy |

Wire formats, minimum parameters, and per-algorithm guidance:
[Algorithms](https://zozi96.github.io/hash-forge/algorithms/).

## Password Policies

```python
from hash_forge import HashManager, PasswordHashPolicy

hash_manager = HashManager.from_policy(PasswordHashPolicy.recommended())
hashed = hash_manager.hash("my_secure_password")

ok, replacement_hash = hash_manager.verify_and_update("my_secure_password", hashed)
if replacement_hash is not None:
    ...  # store it: parameters or preferred algorithm changed
```

Use `PasswordHashPolicy.fips()` for a PBKDF2-HMAC-SHA256 profile backed by
OpenSSL, or `legacy_compat()` when migrating older stored hashes. Details:
[Password policies](https://zozi96.github.io/hash-forge/password-policies/).

## Async

Every synchronous method has an async equivalent (`hash_async`,
`verify_async`, `hash_many_async`, `verify_many_async`) that runs in the
bounded concurrency pool instead of blocking the event loop — built for
FastAPI-style services. See
[Async & concurrency](https://zozi96.github.io/hash-forge/async-concurrency/)
and [`examples/async_fastapi.py`](https://github.com/Zozi96/hash-forge/blob/main/examples/async_fastapi.py).

## Documentation

- [Getting started](https://zozi96.github.io/hash-forge/getting-started/)
- [Algorithms](https://zozi96.github.io/hash-forge/algorithms/)
- [Native APIs](https://zozi96.github.io/hash-forge/native-apis/)
- [Async & concurrency](https://zozi96.github.io/hash-forge/async-concurrency/)
- [Migrating from Passlib](https://zozi96.github.io/hash-forge/migration-passlib/)
- [Security](https://zozi96.github.io/hash-forge/security/)
- [Benchmarks](https://zozi96.github.io/hash-forge/benchmarks/)
- [API reference](https://zozi96.github.io/hash-forge/api/)
- [Changelog](https://zozi96.github.io/hash-forge/changelog/)

## Contributing

Contributions are welcome — see the [Contributing Guide](https://github.com/Zozi96/hash-forge/blob/main/CONTRIBUTING.md) for
development setup, tests, and pull request guidelines.

## Security

For the security posture, hardening guarantees, and vulnerability reporting,
see the [Security Policy](https://github.com/Zozi96/hash-forge/blob/main/SECURITY.md).

## License

MIT — see the [LICENSE](https://github.com/Zozi96/hash-forge/blob/main/LICENSE) file for details.
