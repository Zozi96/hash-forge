# Password policies

A `PasswordHashPolicy` is a versioned, frozen profile: preferred
algorithm, the algorithms allowed alongside it, their constructor
options, and which categories may be hashed or only verified. Policies
keep cost parameters in one auditable place instead of scattered
through call sites.

```python
from hash_forge import HashManager, PasswordHashPolicy

manager = HashManager.from_policy(PasswordHashPolicy.recommended())
```

## Built-in profiles

| Profile | Preferred | Also verifies | Notes |
| --- | --- | --- | --- |
| `PasswordHashPolicy.recommended()` | `argon2` (t=3, m=65536, p=1) | `pbkdf2_sha256`, `bcrypt_sha256`, `scrypt` | Modern default for new applications |
| `PasswordHashPolicy.fips()` | `pbkdf2_sha256` (600k iterations, `backend="hashlib"`) | `pbkdf2_sha1` | Derives only through OS OpenSSL (`hashlib.pbkdf2_hmac`); sets `fips_mode=True` |
| `PasswordHashPolicy.legacy_compat()` | `pbkdf2_sha256` | `pbkdf2_sha1`, `bcrypt`, `bcrypt_sha256`, `scrypt`, `ripemd160` | Verify a legacy user base while new hashes use PBKDF2-SHA256 |

## Calibrate costs to your hardware

`calibrate(target_ms=250, algorithm=...)` measures real hashing time
on the current machine and raises the cost until the target is met.
It supports more than PBKDF2:

```python
policy = PasswordHashPolicy.calibrate(target_ms=250, algorithm="argon2")
manager = HashManager.from_policy(policy)
```

| Algorithm | What calibration raises |
| --- | --- |
| `pbkdf2_sha256` | Iterations (doubling, up to 2,000,000) |
| `argon2` | `time_cost` first, then `memory_cost` |
| `scrypt` | Work factor N (doubling, up to 2²⁰) |
| `bcrypt`, `bcrypt_sha256` | Rounds (up to 20) |

Other algorithms raise `UnsupportedAlgorithmError`.

## Inspect, detect rehash, upgrade on login

```python
info = manager.inspect(stored_hash)
# e.g. {"algorithm": "argon2", "category": "password", "deprecated": False,
#       "time_cost": ..., "memory_cost": ..., "parallelism": ...}
```

`inspect()` returns parsed cost parameters consistently across
algorithms — including Argon2 and Scrypt — without exposing the raw
hash. Foreign PHC/Passlib/Django hashes are reported through the
interop inspector as well.

The login flow that keeps a user base current:

```python
if manager.needs_rehash(stored_hash):
    ...  # parameters or preferred algorithm are outdated

ok, new_hash = manager.verify_and_update(password, stored_hash)
if ok and new_hash is not None:
    store(new_hash)
```

`verify_and_update()` returns `(False, None)` on a wrong password,
`(True, None)` when the stored hash is already current, and
`(True, new_hash)` when verification succeeded *and* a rehash was
needed — because the policy changed, the parameters aged, a pepper
rotated, or the hash came from a foreign format. `rotate(password,
old_hash)` is the simpler primitive underneath: verify, then re-hash
with the preferred hasher, or return `None`.
