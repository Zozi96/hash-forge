# Migrating from Passlib (and Django / PHC)

Hash Forge verifies foreign password formats in place and migrates
them to its preferred algorithm on the next successful login — no
offline conversion, no password reset campaign.

## Supported foreign formats

- **Standard PHC strings** — `$argon2id$…`, `$2b$…` (bcrypt),
  `$scrypt$…`
- **Passlib hashes** — including its bcrypt and `pbkdf2_sha256`
  formats
- **Django hashes** — e.g. `pbkdf2_sha256$600000$<salt>$<base64 hash>`

```python
from hash_forge import HashManager

manager = HashManager.from_algorithms("argon2", "pbkdf2_sha256")

ok, new_hash = manager.verify_and_update(password, foreign_hash)
if ok and new_hash is not None:
    store(new_hash)  # now a native hash-forge Argon2 hash
```

Runnable, with real vectors for all three families:
`examples/passlib_migration.py`.

## Timing-safe login — `verify_or_dummy()`

If "user not found" returns faster than "wrong password", attackers
can enumerate accounts by timing. `verify_or_dummy()` always performs
a full verification — against a precomputed dummy hash of the
preferred algorithm when there is no stored hash:

```python
user = get_user(username)
stored = user.password_hash if user else None

if not manager.verify_or_dummy(password, stored):
    raise HTTPException(401, "Invalid credentials")  # same error either way
```

An async variant, `verify_or_dummy_async()`, follows the same contract
and respects the [bounded pool](async-concurrency.md).

## Rotating peppers

A *pepper* is an application-level secret keyed into the password
before hashing (HMAC-SHA256). Unlike the salt, it is **not** stored
with the hash — keep it in a KMS/HSM or environment secret. Peppers
are versioned so they can rotate without invalidating users:

```python
from hash_forge import HashManager
from hash_forge.hashers import PBKDF2Sha256Hasher

# After rotation: v2 is active, v1 only verifies
manager = HashManager(
    PBKDF2Sha256Hasher(),
    pepper=b"pepper-v2-secret",
    pepper_id="v2",
    previous_peppers={"v1": b"pepper-v1-secret"},
)

ok, rotated = manager.verify_and_update(password, old_v1_hash)
# rotated carries the $pepper:v2 suffix; needs_rehash() flagged it
```

Hashes record their pepper version in a `$pepper:<id>` suffix.
`needs_rehash()` returns `True` for hashes made with an older
`pepper_id`, and `verify_and_update()` re-keys them on login. Keep old
pepper versions in `previous_peppers` until every hash has rotated.
In `v5.0.0`, peppers live strictly inside Rust `Zeroizing<Vec<u8>>`
(metadata-only properties `has_pepper`, `pepper_id`,
`previous_pepper_ids`; no plaintext getters), apply consistently across
`hash`/`verify`, `hash_bytes`/`verify_bytes`, and
`hash_many`/`verify_many`, and wipe deterministically on
`manager.close()` / `with HashManager(...) as manager:` (failing closed
on subsequent hashing).
Full runnable version: `examples/rotating_pepper.py`.
