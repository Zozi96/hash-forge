<div class="forge-hero" markdown>

# Hash Forge

Password hashing and data integrity for Python — every algorithm powered
by a **native Rust core**, with **zero external Python runtime
dependencies**.

`pip install hash-forge` — and Argon2id, BCrypt, Scrypt, PBKDF2, BLAKE3
and the rest are already there.

<div class="forge-badges">
<span class="forge-badge">v5.0.1</span>
<span class="forge-badge">Python 3.11+</span>
<span class="forge-badge">Rust core · PyO3 / maturin</span>
<span class="forge-badge">Zero runtime dependencies</span>
<span class="forge-badge">MIT</span>
</div>

</div>

## Why Hash Forge?

- **One install, every algorithm.** All built-in non-FIPS hashers run
  on audited Rust crates (`argon2`, `bcrypt`, `scrypt`, `pbkdf2`,
  RustCrypto, official `blake3`) inside a decoupled pure-Rust domain
  (`hash_forge._native`). No extras to pick, no optional dependency
  missing in production.
- **Formats you already have keep working.** v3.x and v4.x hash strings
  verify byte-for-byte in v5.0 — and so do standard PHC strings, Passlib
  hashes and Django hashes, which migrate on login via
  `verify_and_update()`.
- **Production auth ergonomics.** Password policies with calibration,
  `verify_or_dummy()` against user-enumeration timing leaks, strictly
  encapsulated rotating peppers (`Zeroizing<Vec<u8>>` in Rust), and a
  unified sync+async `ResourceLimiter` with memory/CPU bounds for web
  workloads.
- **Native speed where it matters.** Binary, file-streaming and parallel
  `rayon` batch APIs (digests and all six built-in password KDFs) that
  cross the Python/Rust boundary once and release the GIL: `hash_bytes`,
  `hash_file`, `hash_many`.

## Quick example

```python
from hash_forge import HashManager

manager = HashManager.from_algorithms("argon2")

hashed = manager.hash("my_secure_password")
assert manager.verify("my_secure_password", hashed)
assert not manager.needs_rehash(hashed)
```

For logins, prefer the policy API and transparent upgrades:

```python
from hash_forge import HashManager, PasswordHashPolicy

manager = HashManager.from_policy(PasswordHashPolicy.recommended())

ok, new_hash = manager.verify_and_update(password, stored_hash)
if ok and new_hash is not None:
    store(new_hash)  # algorithm or parameters were upgraded
```

## Where to go next

| I want to… | Go to |
| --- | --- |
| Install and run my first hash | [Getting started](getting-started.md) |
| Pick an algorithm | [Algorithms](algorithms.md) |
| Set a password policy, calibrate costs | [Password policies](password-policies.md) |
| Hash bytes, files or 10k items at once | [Native APIs](native-apis.md) |
| Use it in FastAPI / async code safely | [Async & concurrency](async-concurrency.md) |
| Migrate a Passlib / Django user base | [Migrating from Passlib](migration-passlib.md) |
| Look up a class or method | [API reference](api.md) |
| Upgrade from v3.x | [Migration v3 → v4](migration-v3-to-v4.md) |
| Upgrade from v4.x | [Migration v4 → v5](migration-v4-to-v5.md) |
| See what changed in each release | [Changelog](changelog.md) |

<div class="forge-changelog-card" markdown>

**📋 [Changelog](changelog.md)** — every release, documented: what was
added, changed or fixed in v5.0.1, v5.0.0, v4.0.0, v3.2.1 and all earlier versions.

</div>
