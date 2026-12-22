"""Access layer for the native Rust core (`hash_forge._native`).

All hashers go through this module. When the native extension is
available it is used exclusively; the fallbacks below only use the
Python standard library (or, for BLAKE3/RIPEMD-160 on a source-only
install without a Rust toolchain, the legacy optional packages if they
happen to be installed). No external package is ever *required*.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import os
from types import ModuleType

_native: ModuleType | None
try:
    _native = importlib.import_module("hash_forge._native")
    NATIVE_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without a wheel
    _native = None
    NATIVE_AVAILABLE = False


def native_available() -> bool:
    """Return True when the Rust extension is importable."""
    return NATIVE_AVAILABLE


def digest_bytes(algorithm: str, data: bytes) -> bytes:
    """Return raw digest bytes for a named digest algorithm."""
    if _native is not None:
        return bytes(_native.digest_bytes(algorithm, data))
    if algorithm == "blake3":
        try:
            blake3_module = importlib.import_module("blake3")
        except ImportError:
            raise ImportError(
                "blake3 requires the native hash_forge._native extension "
                "(install a prebuilt hash-forge wheel or build with maturin)"
            ) from None
        hasher = blake3_module.blake3()
        hasher.update(data)
        return bytes(hasher.digest())
    if algorithm == "ripemd160":
        try:
            return hashlib.new("ripemd160", data).digest()
        except (ValueError, TypeError):
            ripemd = importlib.import_module("Crypto.Hash.RIPEMD160")
            return bytes(ripemd.new(data).digest())
    return hashlib.new(algorithm, data).digest()


def blake2b_digest(data: bytes, key: bytes, digest_size: int) -> bytes:
    """Return BLAKE2b digest bytes with configurable key/digest size."""
    if _native is not None:
        return bytes(_native.blake2b_digest(data, key, digest_size))
    return hashlib.blake2b(data, digest_size=digest_size, key=key).digest()


def random_bytes(n: int) -> bytes:
    """Return ``n`` CSPRNG bytes (Rust `getrandom` when native)."""
    if _native is not None:
        return bytes(_native.random_bytes(n))
    return os.urandom(n)


def constant_time_eq(a: bytes, b: bytes) -> bool:
    """Constant-time comparison (Rust `subtle` when native)."""
    if _native is not None:
        return bool(_native.constant_time_eq(a, b))
    return hmac.compare_digest(a, b)


def hash_file_bytes(algorithm: str, path: str, suffix: bytes = b"") -> bytes:
    """Hash a file with bounded memory (native chunked/mmap streaming)."""
    if _native is not None:
        return bytes(_native.hash_file(algorithm, path, suffix))
    hasher = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    if suffix:
        hasher.update(suffix)
    return hasher.digest()


def hash_many_digest(algorithm: str, items: list[bytes]) -> list[bytes]:
    """Parallel batch digest (single FFI crossing, GIL released, rayon)."""
    if _native is not None:
        return [bytes(item) for item in _native.hash_many_digest(algorithm, items)]
    return [digest_bytes(algorithm, item) for item in items]


def hash_many_blake2b(items: list[bytes], key: bytes, digest_size: int) -> list[bytes]:
    """Parallel batch BLAKE2b digest."""
    if _native is not None:
        return [bytes(item) for item in _native.hash_many_blake2b(items, key, digest_size)]
    return [blake2b_digest(item, key, digest_size) for item in items]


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
    if _native is not None:
        return str(_native.argon2_hash(password, time_cost, memory_cost, parallelism, hash_len, salt_len))
    argon2_module = importlib.import_module("argon2")
    hasher = argon2_module.PasswordHasher(
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=hash_len,
        salt_len=salt_len,
    )
    return str(hasher.hash(password))


def argon2_verify(password: bytes, phc: str) -> bool:
    """Verify a password against an Argon2 PHC string."""
    if _native is not None:
        return bool(_native.argon2_verify(password, phc))
    try:
        argon2_module = importlib.import_module("argon2")
        argon2_module.PasswordHasher().verify(phc, password)
        return True
    except Exception:
        return False


def argon2_needs_rehash(phc: str, time_cost: int, memory_cost: int, parallelism: int, hash_len: int) -> bool:
    """True when PHC parameters differ from the configured ones."""
    if _native is not None:
        return bool(_native.argon2_needs_rehash(phc, time_cost, memory_cost, parallelism, hash_len))
    try:
        argon2_module = importlib.import_module("argon2")
        hasher = argon2_module.PasswordHasher(
            time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism, hash_len=hash_len
        )
        return bool(hasher.check_needs_rehash(phc))
    except Exception:
        return False


def bcrypt_hash(password: bytes, cost: int) -> str:
    """bcrypt hash; returns the ``$2b$...`` string."""
    if _native is not None:
        return str(_native.bcrypt_hash(password, cost))
    bcrypt_module = importlib.import_module("bcrypt")
    return str(bcrypt_module.hashpw(password, bcrypt_module.gensalt(cost)).decode("ascii"))


def bcrypt_verify(password: bytes, hashed: str) -> bool:
    """Verify a password against a bcrypt hash string."""
    if _native is not None:
        return bool(_native.bcrypt_verify(password, hashed))
    try:
        bcrypt_module = importlib.import_module("bcrypt")
        return bool(bcrypt_module.checkpw(password, hashed.encode("ascii")))
    except Exception:
        return False


def scrypt_derive(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    """Derive a key with scrypt."""
    if _native is not None:
        return bytes(_native.scrypt_derive(password, salt, n, r, p, dklen))
    maxmem = 256 * n * r * p
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=dklen)


def pbkdf2_derive(password: bytes, salt: bytes, iterations: int, algorithm: str, dklen: int) -> bytes:
    """Derive a key with PBKDF2-HMAC (``algorithm`` is ``sha256``/``sha1``)."""
    if _native is not None:
        return bytes(_native.pbkdf2_derive(password, salt, iterations, algorithm, dklen))
    return hashlib.pbkdf2_hmac(algorithm, password, salt, iterations, dklen=dklen)


def pbkdf2_derive_hashlib(password: bytes, salt: bytes, iterations: int, algorithm: str, dklen: int) -> bytes:
    """PBKDF2 via OS OpenSSL (``hashlib.pbkdf2_hmac``) — the FIPS path.

    This intentionally never touches the Rust core so that
    ``PasswordHashPolicy.fips()`` keeps using the FIPS-validated OpenSSL
    module provided by the operating system / Python build.
    """
    return hashlib.pbkdf2_hmac(algorithm, password, salt, iterations, dklen=dklen)
