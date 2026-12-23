# Migrating from v4.x to v5.0

Hash Forge `5.0.0` completes the multi-phase Rust core consolidation
(`v4.1`–`v4.3`) by removing deprecated legacy APIs, empty packaging extras,
the legacy SHA-512-backed `WhirlpoolHasher`, and plaintext secret accessors.

If you already use canonical algorithm names (`blake2`, `ripemd160`), plain
`pip install hash-forge`, and avoid reading raw peppers or keys back from
manager/hasher instances, upgrading requires **no code changes**.

## Breaking changes summary

| Area | Removed in `v5.0.0` | Replacement |
| --- | --- | --- |
| Empty packaging extras | `hash-forge[bcrypt]`, `[argon2]`, `[crypto]`, `[blake3]` | `pip install hash-forge` (only `[docs]` remains) |
| Native availability probes | `hash_forge.native.NATIVE_AVAILABLE`, `native_available()` | `hash_forge._native` is unconditionally required on import |
| Legacy loader APIs | `EXTRA_BY_MODULE`, `PHasher.library_module`, `PHasher.load_library()` | Remove calls; all built-in algorithms execute in Rust |
| Unused PBKDF2 class attr | `PBKDF2Sha256Hasher.digest`, `PBKDF2Sha1Hasher.digest` | Remove references; PBKDF2 uses `_native` (or `hashlib.pbkdf2_hmac` in FIPS mode) |
| Legacy Whirlpool hasher | `WhirlpoolHasher` and `"whirlpool"` identifier | Migrate stored hashes offline; use `argon2`/`pbkdf2_sha256` for passwords or `blake3`/`sha3_256` for digests |
| Factory & policy aliases | `"blake2b"` and `"RIPEMD-160"` in `HasherFactory`, `AlgorithmType`, and `policy.py` | Use `"blake2"` and `"ripemd160"` (existing stored `blake2b$...` and `RIPEMD-160$...` hashes still verify and report `needs_rehash() == True`) |
| Plaintext secret properties | `HashManager.pepper`, `HashManager.previous_peppers`, `HashManager._pepper_for`, `NativePepperRing.pepper_bytes()`, `NativePepperRing.previous_peppers_bytes()`, `Blake2Hasher.key` (getter/setter), `NativeBlake2Key.key_bytes()` | Use metadata-only properties (`has_pepper`, `pepper_id`, `previous_pepper_ids`, `Blake2Hasher.has_key`, `Blake2Hasher.key_len`) and `Blake2Hasher.rotate_key()` |

## Code migration examples

### Installation

```bash
# Before (v3/v4 no-op extras)
pip install "hash-forge[argon2,bcrypt,crypto,blake3]"

# After (v5.0)
pip install hash-forge
```

### Canonical algorithm names

```python
# Before
manager = HashManager.from_algorithms("blake2b", "RIPEMD-160")

# After
manager = HashManager.from_algorithms("blake2", "ripemd160")
```

Existing stored digests prefixed with `blake2b$...` or `RIPEMD-160$...`
continue to verify through `Blake2Hasher` and `Ripemd160Hasher`, and
`needs_rehash()` returns `True` so you can re-encode them under canonical
prefixes.

### Strict secret encapsulation

```python
# Before (v4.x compatibility copies)
assert manager.pepper is not None
old_key = blake2.key
blake2.key = "new-secret"

# After (v5.0: secrets stay strictly in Rust Zeroizing<Vec<u8>>)
assert manager.has_pepper is True
assert manager.pepper_id == "v2"
assert manager.previous_pepper_ids == frozenset({"v1"})

assert blake2.has_key is True
assert blake2.key_len > 0
blake2.rotate_key(b"new-secret")  # wipes previous key deterministically
```

Always call `.close()` (or use `with HashManager(...) as mgr:` /
`with Blake2Hasher(...) as h:`) to deterministically zeroize secret buffers
when shutting down.

## Architectural checkpoint: single Rust crate

At the `v5.0` checkpoint we evaluated splitting `rust/src/domain/` into a
standalone Cargo workspace crate (`crates/hash-forge-core` +
`crates/hash-forge-py`). We decided to **keep the single Rust crate**
(`rust/src/domain/` with zero `pyo3` imports + thin `rust/src/py/` bindings):

- **Simpler packaging & CI:** `maturin`, `sdist`, `cargo deny`, and the
  8-target wheel matrix remain minimal with zero workspace coordination
  overhead.
- **Preserved extraction boundary:** `rust/src/domain/` already has zero
  `pyo3` dependencies and a standalone `CoreError` type, so extracting a
  separate `hash-forge-core` crate remains straightforward if a non-Python
  Rust consumer appears later.
