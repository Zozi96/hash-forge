# Algorithms

Identifiers are the `AlgorithmType` literals accepted by
`HashManager.from_algorithms()`, `HashManager.quick_hash()` and the
builder. `classify_algorithm()` groups them into `password`, `digest`,
`legacy` and `deprecated` — policies refuse digest/deprecated
algorithms for new password hashes.

| Identifier | Category | Use it for | Wire format |
| --- | --- | --- | --- |
| `argon2` | password | Passwords — first choice (Argon2id) | `argon2$argon2id$v=19$m=<mem>,t=<time>,p=<par>$<salt>$<hash>` (PHC) |
| `bcrypt` | password | Passwords, ≤ 72-byte inputs | `bcrypt$2b$<rounds>$<salt+hash>` style native format — see note below |
| `bcrypt_sha256` | password | Passwords of arbitrary length | Same family as `bcrypt`, over an ASCII-hex SHA-256 pre-hash |
| `scrypt` | password | Passwords, memory-hard alternative | `scrypt$<n>$<b64 salt>$<r>$<p>$<b64 hash>` |
| `pbkdf2_sha256` | password | Passwords, NIST/FIPS-friendly path | `pbkdf2_sha256$<iterations>$<hex salt>$<hex hash>` |
| `pbkdf2_sha1` | legacy | Verifying old PBKDF2-SHA1 hashes | `pbkdf2_sha1$<iterations>$<hex salt>$<hex hash>` |
| `blake3` | digest | Data integrity, file hashing | `blake3$<hex>` |
| `blake2` | digest | Data integrity, keyed hashing | `blake2$<digest_size>$<hex>` (stored `blake2b$…` verifies) |
| `sha3_256` | digest | Data integrity | `sha3_256$<salt>$<hex>` |
| `sha3_512` | digest | Data integrity | `sha3_512$<salt>$<hex>` |
| `ripemd160` | legacy | Verifying legacy RIPEMD-160 digests | `ripemd160$<hex>` (stored `RIPEMD-160$…` verifies) |

!!! note "Exact stored formats"
    The table summarizes each family. Argon2 stores the standard PHC
    string after the `argon2` prefix; BCrypt hashers delegate to the
    Rust `bcrypt` crate and preserve the v3.x/v4.x stored format exactly
    (bidirectional test vectors in the test suite).

## Password algorithms

### Argon2id — `argon2`

Default recommendation. Parameters: `time_cost` (≥ 2, default 3),
`memory_cost` in KiB (≥ 32768, default 65536), `parallelism`,
`hash_len`. Verification enforces DoS caps (`max_time_cost`,
`max_memory_cost`, `max_parallelism`).

### BCrypt — `bcrypt` / `bcrypt_sha256`

`rounds` ≥ 12 (default 12). Plain BCrypt rejects passwords longer than
72 bytes instead of silently truncating them; use `bcrypt_sha256` —
which pre-hashes with SHA-256 — for arbitrary-length passwords.

### Scrypt — `scrypt`

Parameters: `work_factor` (N, ≥ 16384, default 32768), `block_size`
(r, default 8), `parallelism` (p, default 1). Stored-hash verification
is bounded by maximum work factor / block size / parallelism guards.

### PBKDF2 — `pbkdf2_sha256` / `pbkdf2_sha1`

`iterations` ≥ 150,000. PBKDF2 hashers accept `backend="hashlib"` to
derive through OS OpenSSL (`hashlib.pbkdf2_hmac`) — that is the backend
`PasswordHashPolicy.fips()` selects. SHA1 is legacy: verify old hashes,
do not create new password hashes with it.

## Digest algorithms

BLAKE3, BLAKE2b, SHA-3-256 and SHA-3-512 are fast digests for data
integrity — **not** password hashing. BLAKE2 accepts an optional `key`
(`str | bytes`) and `digest_size`; keys stay strictly encapsulated in
Rust `Zeroizing<Vec<u8>>` (`has_key`, `key_len`), rotate via
`Blake2Hasher.rotate_key()`, and wipe deterministically on `.close()` /
context-manager exit. SHA-3 hashers generate a random salt
(`salt_length`, default 16). These algorithms — along with the six
built-in password KDFs — support parallel batches via the
[native streaming and batch APIs](native-apis.md).

## Legacy

- `ripemd160` — legacy 160-bit digest, verification-oriented. Legacy
  stored prefixes (`blake2b$...` and `RIPEMD-160$...`) still verify and
  report `needs_rehash() == True`.
- `whirlpool` (SHA-512-backed legacy wrapper) was removed in `v5.0.0`.
