# Getting started

## Installation

```bash
pip install hash-forge
```

That is the whole install. Every algorithm ships inside the wheel,
powered by the native Rust core (`hash_forge._native`, PyO3 +
maturin, abi3-py311) — there are **zero external Python runtime
dependencies**.

### Wheels and platforms

Prebuilt abi3 wheels (one per platform, covering Python 3.11+) are
published for:

- manylinux and musllinux — x86_64 and aarch64
- macOS — x86_64 and arm64
- Windows — x64 and arm64

Building from the sdist is possible but requires a stable Rust
toolchain, because the native core is compiled locally.

### Upgrading from v3.x or v4.x

Empty compatibility extras (`argon2`, `bcrypt`, `crypto`, `blake3`)
were removed in `v5.0.0`. Install with plain `pip install hash-forge`
(only `[docs]` remains for building the documentation). See
[Migration v4 → v5](migration-v4-to-v5.md) (or
[Migration v3 → v4](migration-v3-to-v4.md) when coming from `v3.x`).

## Quickstart

### 1. Create a manager

The first algorithm is the *preferred* one — it produces new hashes.
The rest stay available for verification, which is what makes
migrations painless.

```python
from hash_forge import HashManager

manager = HashManager.from_algorithms("argon2", "pbkdf2_sha256")
```

### 2. Hash and verify

```python
hashed = manager.hash("my_secure_password")

manager.verify("my_secure_password", hashed)  # True
manager.verify("wrong_password", hashed)      # False
manager.needs_rehash(hashed)                  # False
```

### 3. One-off hashing

```python
hashed = HashManager.quick_hash("my_password")  # PBKDF2-SHA256 by default
hashed = HashManager.quick_hash("my_password", algorithm="argon2", time_cost=4)
hashed = HashManager.quick_hash("my_password", algorithm="bcrypt", rounds=14)
```

### 4. Configure with the builder

```python
manager = (
    HashManager.builder()
    .with_algorithm("argon2", time_cost=4, memory_cost=65536, parallelism=1)
    .with_algorithm("bcrypt", rounds=14)
    .with_preferred("argon2")
    .build()
)
```

### 5. Configure hashers directly

```python
from hash_forge import HashManager
from hash_forge.hashers import Argon2Hasher, PBKDF2Sha256Hasher

manager = HashManager(
    Argon2Hasher(time_cost=4),
    PBKDF2Sha256Hasher(iterations=200_000),
)
```

!!! tip "Next steps"
    Use a [password policy](password-policies.md) instead of hand-tuning
    parameters in production code, and read the
    [security guidance](security.md) before shipping a login endpoint.
