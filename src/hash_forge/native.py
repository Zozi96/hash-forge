"""Runtime bridge to the mandatory native Rust extension ``hash_forge._native``.

Every digest and password KDF call executes inside ``hash_forge._native``
with zero external Python runtime dependencies.

FIPS note: ``pbkdf2_derive_hashlib`` intentionally always uses Python's
``hashlib.pbkdf2_hmac`` (OS OpenSSL) and never touches the Rust core, so
``PasswordHashPolicy.fips()`` remains FIPS-compatible.
"""

from __future__ import annotations

import hashlib
import os

try:
    from hash_forge import _native
except ImportError as exc:  # pragma: no cover - requires missing native build
    raise ImportError(
        "hash_forge._native extension is required. "
        "Install a prebuilt hash-forge wheel or build from source with maturin."
    ) from exc

DEFAULT_ARGON2_MAX_MEMORY_COST = 1_048_576
DEFAULT_ARGON2_MAX_TIME_COST = 64
DEFAULT_ARGON2_MAX_PARALLELISM = 16

NATIVE_AVAILABLE: bool = True


def native_available() -> bool:
    """Return True (the native Rust extension is mandatory since v4.1)."""
    return True


def _as_bytes_like(data: bytes | bytearray | memoryview) -> bytes | bytearray:
    """Pass bytes/bytearray directly (zero-copy) and convert memoryview."""
    if isinstance(data, memoryview):
        return bytes(data)
    return data


def digest_bytes(algorithm: str, data: bytes | bytearray | memoryview) -> bytes:
    """Return raw digest bytes for a named digest algorithm."""
    return _native.digest_bytes(algorithm, _as_bytes_like(data))


def blake2b_digest(
    data: bytes | bytearray | memoryview,
    key: bytes | bytearray | memoryview,
    digest_size: int,
) -> bytes:
    """Return BLAKE2b digest bytes with configurable key/digest size."""
    return _native.blake2b_digest(_as_bytes_like(data), _as_bytes_like(key), digest_size)


def hmac_sha256_hex(
    key: bytes | bytearray | memoryview,
    data: bytes | bytearray | memoryview,
) -> str:
    """Return lowercase hex HMAC-SHA256 digest via Rust ``hmac`` + ``sha2``."""
    return _native.hmac_sha256_hex(_as_bytes_like(key), _as_bytes_like(data))


def random_bytes(n: int) -> bytes:
    """Return ``n`` CSPRNG bytes via Rust ``getrandom``."""
    return _native.random_bytes(n)


def constant_time_eq(a: bytes, b: bytes) -> bool:
    """Constant-time comparison via Rust ``subtle``."""
    return _native.constant_time_eq(a, b)


def hash_file_bytes(algorithm: str, path: str | os.PathLike[str], suffix: bytes = b"") -> bytes:
    """Hash a file with bounded memory (native chunked/mmap streaming)."""
    return _native.hash_file(algorithm, os.fspath(path), suffix)


def hash_file_blake2b(path: str | os.PathLike[str], key: bytes, digest_size: int) -> bytes:
    """Stream a file through BLAKE2b with configurable key and digest size."""
    return _native.hash_file_blake2b(os.fspath(path), key, digest_size)


def hash_many_digest(algorithm: str, items: list[bytes]) -> list[bytes]:
    """Parallel batch digest (single FFI crossing, GIL released, rayon)."""
    return _native.hash_many_digest(algorithm, list(items))


def hash_many_blake2b(items: list[bytes], key: bytes, digest_size: int) -> list[bytes]:
    """Parallel batch BLAKE2b digest."""
    return _native.hash_many_blake2b(list(items), key, digest_size)


def hash_many_salted_digest(algorithm: str, items: list[bytes], salt_len: int) -> list[tuple[str, bytes]]:
    """Parallel batch salted digest (returns list of ``(salt_hex, digest_bytes)``)."""
    return _native.hash_many_salted_digest(algorithm, list(items), salt_len)


def verify_many_digest(algorithm: str, pairs: list[tuple[bytes, bytes]]) -> list[bool]:
    """Parallel batch digest verification (constant-time via ``subtle``)."""
    return _native.verify_many_digest(algorithm, list(pairs))


def verify_many_blake2b(pairs: list[tuple[bytes, bytes]], key: bytes, digest_size: int) -> list[bool]:
    """Parallel batch BLAKE2b verification (constant-time via ``subtle``)."""
    return _native.verify_many_blake2b(list(pairs), key, digest_size)


def verify_many_salted_digest(algorithm: str, triples: list[tuple[bytes, bytes, bytes]]) -> list[bool]:
    """Parallel batch salted digest verification (``data || salt`` vs ``expected``)."""
    return _native.verify_many_salted_digest(algorithm, list(triples))


# --- Password KDFs (ticket #42) ---


def argon2_hash(
    password: bytes,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
    hash_len: int,
    salt_len: int,
) -> str:
    """Argon2id hash; returns the PHC string (``$argon2id$...``)."""
    return _native.argon2_hash(password, time_cost, memory_cost, parallelism, hash_len, salt_len)


def argon2_verify(
    password: bytes,
    phc: str,
    max_memory_cost: int = DEFAULT_ARGON2_MAX_MEMORY_COST,
    max_time_cost: int = DEFAULT_ARGON2_MAX_TIME_COST,
    max_parallelism: int = DEFAULT_ARGON2_MAX_PARALLELISM,
) -> bool:
    """Verify a password against an Argon2 PHC string with DoS cost bounds."""
    return _native.argon2_verify(password, phc, max_memory_cost, max_time_cost, max_parallelism)


def argon2_needs_rehash(phc: str, time_cost: int, memory_cost: int, parallelism: int, hash_len: int) -> bool:
    """True when PHC parameters differ from the configured ones."""
    return _native.argon2_needs_rehash(phc, time_cost, memory_cost, parallelism, hash_len)


def bcrypt_hash(password: bytes, cost: int) -> str:
    """bcrypt hash; returns the ``$2b$...`` string."""
    return _native.bcrypt_hash(password, cost)


def bcrypt_verify(password: bytes, hashed: str) -> bool:
    """Verify a password against a bcrypt hash string."""
    return _native.bcrypt_verify(password, hashed)


def bcrypt_sha256_hash(password: bytes, cost: int) -> str:
    """bcrypt_sha256 hash; SHA-256 ASCII-hex pre-hash + bcrypt in Rust."""
    return _native.bcrypt_sha256_hash(password, cost)


def bcrypt_sha256_verify(password: bytes, hashed: str) -> bool:
    """Verify a password against a bcrypt_sha256 hash string in Rust."""
    return _native.bcrypt_sha256_verify(password, hashed)


def scrypt_derive(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    """Derive a key with scrypt."""
    return _native.scrypt_derive(password, salt, n, r, p, dklen)


def pbkdf2_derive(password: bytes, salt: bytes, iterations: int, algorithm: str, dklen: int) -> bytes:
    """Derive a key with PBKDF2-HMAC (``algorithm`` is ``sha256``/``sha1``/``sha512``)."""
    return _native.pbkdf2_derive(password, salt, iterations, algorithm, dklen)


def pbkdf2_derive_hashlib(password: bytes, salt: bytes, iterations: int, algorithm: str, dklen: int) -> bytes:
    """PBKDF2 via OS OpenSSL (``hashlib.pbkdf2_hmac``) — the FIPS path.

    This intentionally never touches the Rust core so that
    ``PasswordHashPolicy.fips()`` keeps using the FIPS-validated OpenSSL
    module provided by the operating system / Python build.
    """
    return hashlib.pbkdf2_hmac(algorithm, password, salt, iterations, dklen=dklen)


# --- Wire format parsing & interop (ticket #52) ---


def detect_interop_format(hashed: str) -> str | None:
    """Detect foreign PHC/Passlib/Django hash format in Rust."""
    return _native.detect_interop_format(hashed)


def canonical_interop_algorithm(fmt: str, hashed: str) -> str:
    """Map detected foreign format to canonical hash-forge algorithm name."""
    return _native.canonical_interop_algorithm(fmt, hashed)


def inspect_interop(hashed: str) -> dict[str, object] | None:
    """Return inspect metadata for a foreign hash string."""
    return _native.inspect_interop(hashed)


def parse_interop_pbkdf2(hashed: str) -> tuple[str, int, bytes, bytes] | None:
    """Extract ``(digest_name, iterations, salt, expected)`` for foreign PBKDF2 hashes (FIPS path)."""
    return _native.parse_interop_pbkdf2(hashed)


def verify_interop(
    password: bytes,
    hashed: str,
    max_argon2_memory_cost: int = DEFAULT_ARGON2_MAX_MEMORY_COST,
    max_argon2_time_cost: int = DEFAULT_ARGON2_MAX_TIME_COST,
    max_argon2_parallelism: int = DEFAULT_ARGON2_MAX_PARALLELISM,
) -> bool:
    """Verify a password against a foreign-format hash in Rust (non-FIPS path)."""
    return _native.verify_interop(
        password,
        hashed,
        max_argon2_memory_cost,
        max_argon2_time_cost,
        max_argon2_parallelism,
    )


def parse_builtin_hash(hashed: str) -> dict[str, object] | None:
    """Strictly parse a built-in hash-forge wire string in Rust."""
    return _native.parse_builtin_hash(hashed)


def scrypt_hash(
    password: bytes,
    work_factor: int,
    block_size: int,
    parallelism: int,
    dklen: int,
    salt_len: int,
) -> str:
    """Generate a formatted ``scrypt$<N>$<b64_salt>$<r>$<p>$<b64_hash>`` string in Rust."""
    return _native.scrypt_hash(password, work_factor, block_size, parallelism, dklen, salt_len)


def scrypt_verify(
    password: bytes,
    hashed: str,
    min_n: int,
    min_r: int,
    min_p: int,
    max_n: int,
    max_r: int,
    max_p: int,
    default_dklen: int,
) -> bool:
    """Verify a formatted scrypt hash in Rust using constant-time base64 and subtle."""
    return _native.scrypt_verify(password, hashed, min_n, min_r, min_p, max_n, max_r, max_p, default_dklen)


def scrypt_needs_rehash(
    hashed: str,
    work_factor: int,
    block_size: int,
    parallelism: int,
    min_n: int,
    min_r: int,
    min_p: int,
    max_n: int,
    max_r: int,
    max_p: int,
) -> bool:
    """Check whether a formatted scrypt hash needs rehashing in Rust."""
    return _native.scrypt_needs_rehash(
        hashed, work_factor, block_size, parallelism, min_n, min_r, min_p, max_n, max_r, max_p
    )


def estimate_hash_memory_mb(hashed: str) -> float | None:
    """Estimate peak MiB needed to verify a stored native or foreign hash string."""
    return _native.estimate_hash_memory_mb(hashed)


# --- Zeroizing secret containers (ticket #53) ---

NativePepperRing = _native.NativePepperRing
NativeBlake2Key = _native.NativeBlake2Key

# --- Unified resource limiter (ticket #54) ---

NativeResourceLimiter = _native.NativeResourceLimiter
NativeBudgetPermit = _native.NativeBudgetPermit

# --- Parallel rayon KDF batching (ticket #55) ---

hash_many_argon2 = _native.hash_many_argon2
verify_many_argon2 = _native.verify_many_argon2
hash_many_bcrypt = _native.hash_many_bcrypt
verify_many_bcrypt = _native.verify_many_bcrypt
hash_many_scrypt = _native.hash_many_scrypt
verify_many_scrypt = _native.verify_many_scrypt
hash_many_pbkdf2 = _native.hash_many_pbkdf2
verify_many_pbkdf2 = _native.verify_many_pbkdf2
