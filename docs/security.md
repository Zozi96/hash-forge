# Security

This page summarizes the security posture. The canonical policy —
supported versions and how to report a vulnerability — lives in
[`SECURITY.md` in the repository](https://github.com/Zozi96/hash-forge/blob/main/SECURITY.md).

!!! danger "Reporting a vulnerability"
    Do **not** open a public GitHub issue. Email
    **zozi.fer96@gmail.com** with the vulnerability type, affected
    files and code location, reproduction steps, proof-of-concept if
    possible, and impact. Response within 48 hours; supported versions
    are 5.0.x and 4.0.x.

## Recommended choices

For password hashing, in order of preference:

1. **Argon2id** — `PasswordHashPolicy.recommended()`
2. **BCrypt** — at least 12 rounds, 14+ for high security
   (use `bcrypt_sha256` for passwords longer than 72 bytes)
3. **PBKDF2-SHA256** — at least 150,000 iterations, 200,000+ recommended

Never use BLAKE2/BLAKE3, SHA-3, or RIPEMD-160 for passwords (legacy
Whirlpool was removed in v5.0.0):
they are fast digests for data integrity and legacy support, not
password KDFs. PBKDF2-SHA1 is legacy-only.

## Enforced minimums

| Algorithm | Parameter | Minimum | Recommended |
| --- | --- | --- | --- |
| PBKDF2-SHA256 | iterations | 150,000 | 200,000+ |
| BCrypt | rounds | 12 | 14 |
| Scrypt | N | 16,384 | 32,768 |
| Argon2 | time_cost | 2 | 3–4 |
| Argon2 | memory_cost (KiB) | 32,768 | 65,536–131,072 |

Weaker parameters raise a validation error. Stored-hash verification
is also cost-bounded (Argon2, Scrypt and interop PBKDF2 DoS caps), so
a hostile stored hash cannot force unbounded work.

## How the implementation protects you

- **No custom cryptography.** All primitives come from audited Rust
  crates: RustCrypto (`sha2`, `sha3`, `blake2`, `ripemd`, `pbkdf2`,
  `hmac`, `sha1`), the official `blake3` crate, `argon2`, `bcrypt`,
  `scrypt`. CI runs `cargo audit`, `cargo deny`,
  `cargo clippy -- -D warnings` and `cargo fmt --check` on every PR.
- **Constant-time comparison** via `subtle`; secret buffers are wiped
  with `zeroize`; salts come from a CSPRNG (`getrandom`).
- **Rust-owned secret containers:** rotating peppers (`PepperRing`) and
  BLAKE2b keys (`Blake2Key`) live strictly in `Zeroizing<Vec<u8>>`
  inside Rust, expose metadata only (`has_pepper`, `pepper_id`,
  `previous_pepper_ids`, `has_key`, `key_len`), and are wiped
  deterministically on `Drop` or `.close()` (e.g.
  `with HashManager(...) as mgr:` / `with Blake2Hasher(...) as h:`).
  Note the CPython boundary: immutable `str`/`bytes` objects passed by
  your application into constructors or `rotate_key()` cannot be wiped
  in place by Rust.
- **Zero external Python runtime dependencies** since v4.0 — the
  Python supply-chain surface is the wheel itself, and `cargo audit` +
  `cargo deny` run on every PR.
- **FIPS path:** the Rust crates are not FIPS-validated modules. Use
  `PasswordHashPolicy.fips()`, whose PBKDF2 hasher runs with
  `backend="hashlib"` and derives exclusively through OS OpenSSL
  (`hashlib.pbkdf2_hmac`).
- **Timing attacks:** use
  [`verify_or_dummy()`](migration-passlib.md#timing-safe-login-verify_or_dummy)
  so unknown users cost the same verification as known ones, and
  return one identical error for both cases.
- **Peppers:** store them in a KMS/HSM or environment secret, never in
  the database next to the hashes. See
  [rotating peppers](migration-passlib.md#rotating-peppers).

## Application-level reminders

Hash Forge provides slow hashing by default; you still own rate
limiting / CAPTCHA / lockout on login endpoints, and you must never
log password hashes.

## References

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Argon2 — RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)
- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html)
