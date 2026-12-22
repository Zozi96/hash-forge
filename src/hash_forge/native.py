"""Runtime bridge to the native Rust extension ``hash_forge._native``.

When built with ``maturin`` (all prebuilt wheels and normal installs),
every digest and password KDF call executes inside ``hash_forge._native``
with zero external Python runtime dependencies. A stdlib fallback stays
for the rare case where the extension has not been compiled yet (e.g.
running straight from a source checkout).

FIPS note: ``pbkdf2_derive_hashlib`` intentionally always uses Python's
``hashlib.pbkdf2_hmac`` (OS OpenSSL) and never touches the Rust core, so
``PasswordHashPolicy.fips()`` remains FIPS-compatible.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import os
from types import ModuleType
from typing import cast

DEFAULT_ARGON2_MAX_MEMORY_COST = 1_048_576
DEFAULT_ARGON2_MAX_TIME_COST = 64
DEFAULT_ARGON2_MAX_PARALLELISM = 16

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


def _as_bytes_like(data: bytes | bytearray | memoryview) -> bytes | bytearray:
    """Pass bytes/bytearray directly (zero-copy) and convert memoryview."""
    if isinstance(data, memoryview):
        return bytes(data)
    return data


def digest_bytes(algorithm: str, data: bytes | bytearray | memoryview) -> bytes:
    """Return raw digest bytes for a named digest algorithm."""
    payload = _as_bytes_like(data)
    if _native is not None:
        return cast(bytes, _native.digest_bytes(algorithm, payload))
    raw = bytes(payload)
    if algorithm == "blake3":
        try:
            blake3_module = importlib.import_module("blake3")
        except ImportError:
            raise ImportError(
                "blake3 requires the native hash_forge._native extension "
                "(install a prebuilt hash-forge wheel or build with maturin)"
            ) from None
        hasher = blake3_module.blake3()
        hasher.update(raw)
        return cast(bytes, hasher.digest())
    if algorithm == "ripemd160":
        try:
            return hashlib.new("ripemd160", raw).digest()
        except (ValueError, TypeError):
            ripemd = importlib.import_module("Crypto.Hash.RIPEMD160")
            return cast(bytes, ripemd.new(raw).digest())
    return hashlib.new(algorithm, raw).digest()


def blake2b_digest(
    data: bytes | bytearray | memoryview,
    key: bytes | bytearray | memoryview,
    digest_size: int,
) -> bytes:
    """Return BLAKE2b digest bytes with configurable key/digest size."""
    payload = _as_bytes_like(data)
    key_payload = _as_bytes_like(key)
    if _native is not None:
        return cast(bytes, _native.blake2b_digest(payload, key_payload, digest_size))
    return hashlib.blake2b(payload, digest_size=digest_size, key=key_payload).digest()


def random_bytes(n: int) -> bytes:
    """Return ``n`` CSPRNG bytes (Rust ``getrandom`` when native)."""
    if _native is not None:
        return cast(bytes, _native.random_bytes(n))
    return os.urandom(n)


def constant_time_eq(a: bytes, b: bytes) -> bool:
    """Constant-time comparison (Rust ``subtle`` when native)."""
    if _native is not None:
        return cast(bool, _native.constant_time_eq(a, b))
    return hmac.compare_digest(a, b)


def hash_file_bytes(algorithm: str, path: str | os.PathLike[str], suffix: bytes = b"") -> bytes:
    """Hash a file with bounded memory (native chunked/mmap streaming)."""
    path_str = os.fspath(path)
    if _native is not None:
        return cast(bytes, _native.hash_file(algorithm, path_str, suffix))
    hasher = hashlib.new(algorithm)
    with open(path_str, "rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            hasher.update(chunk)
    if suffix:
        hasher.update(suffix)
    return hasher.digest()


def hash_file_blake2b(path: str | os.PathLike[str], key: bytes, digest_size: int) -> bytes:
    """Stream a file through BLAKE2b with configurable key and digest size."""
    path_str = os.fspath(path)
    if _native is not None:
        return cast(bytes, _native.hash_file_blake2b(path_str, key, digest_size))
    hasher = hashlib.blake2b(digest_size=digest_size, key=key)
    with open(path_str, "rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            hasher.update(chunk)
    return hasher.digest()


def hash_many_digest(algorithm: str, items: list[bytes]) -> list[bytes]:
    """Parallel batch digest (single FFI crossing, GIL released, rayon)."""
    if _native is not None:
        return cast(list[bytes], _native.hash_many_digest(algorithm, items))
    return [digest_bytes(algorithm, item) for item in items]


def hash_many_blake2b(items: list[bytes], key: bytes, digest_size: int) -> list[bytes]:
    """Parallel batch BLAKE2b digest."""
    if _native is not None:
        return cast(list[bytes], _native.hash_many_blake2b(items, key, digest_size))
    return [blake2b_digest(item, key, digest_size) for item in items]


def hash_many_salted_digest(algorithm: str, items: list[bytes], salt_len: int) -> list[tuple[str, bytes]]:
    """Parallel batch salted digest (returns list of ``(salt_hex, digest_bytes)``)."""
    if _native is not None:
        return cast(list[tuple[str, bytes]], _native.hash_many_salted_digest(algorithm, items, salt_len))
    results: list[tuple[str, bytes]] = []
    for item in items:
        salt_hex = os.urandom(salt_len).hex()
        results.append((salt_hex, digest_bytes(algorithm, item + salt_hex.encode("ascii"))))
    return results


def verify_many_digest(algorithm: str, pairs: list[tuple[bytes, bytes]]) -> list[bool]:
    """Parallel batch digest verification (constant-time via ``subtle``)."""
    if _native is not None:
        return cast(list[bool], _native.verify_many_digest(algorithm, pairs))
    return [constant_time_eq(digest_bytes(algorithm, data), expected) for data, expected in pairs]


def verify_many_blake2b(pairs: list[tuple[bytes, bytes]], key: bytes, digest_size: int) -> list[bool]:
    """Parallel batch BLAKE2b verification (constant-time via ``subtle``)."""
    if _native is not None:
        return cast(list[bool], _native.verify_many_blake2b(pairs, key, digest_size))
    return [constant_time_eq(blake2b_digest(data, key, digest_size), expected) for data, expected in pairs]


def verify_many_salted_digest(algorithm: str, triples: list[tuple[bytes, bytes, bytes]]) -> list[bool]:
    """Parallel batch salted digest verification (``data || salt`` vs ``expected``)."""
    if _native is not None:
        return cast(list[bool], _native.verify_many_salted_digest(algorithm, triples))
    return [constant_time_eq(digest_bytes(algorithm, data + salt), expected) for data, salt, expected in triples]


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
        return cast(str, _native.argon2_hash(password, time_cost, memory_cost, parallelism, hash_len, salt_len))
    argon2_module = importlib.import_module("argon2")
    hasher = argon2_module.PasswordHasher(
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=hash_len,
        salt_len=salt_len,
    )
    return str(hasher.hash(password))


def argon2_verify(
    password: bytes,
    phc: str,
    max_memory_cost: int = DEFAULT_ARGON2_MAX_MEMORY_COST,
    max_time_cost: int = DEFAULT_ARGON2_MAX_TIME_COST,
    max_parallelism: int = DEFAULT_ARGON2_MAX_PARALLELISM,
) -> bool:
    """Verify a password against an Argon2 PHC string with DoS cost bounds."""
    if _native is not None:
        return cast(
            bool,
            _native.argon2_verify(password, phc, max_memory_cost, max_time_cost, max_parallelism),
        )
    try:
        argon2_module = importlib.import_module("argon2")
        params = argon2_module.extract_parameters(phc)
        if (
            params.memory_cost > max_memory_cost
            or params.time_cost > max_time_cost
            or params.parallelism > max_parallelism
        ):
            return False
        argon2_module.PasswordHasher().verify(phc, password)
        return True
    except Exception:
        return False


def argon2_needs_rehash(phc: str, time_cost: int, memory_cost: int, parallelism: int, hash_len: int) -> bool:
    """True when PHC parameters differ from the configured ones."""
    if _native is not None:
        return cast(bool, _native.argon2_needs_rehash(phc, time_cost, memory_cost, parallelism, hash_len))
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
        return cast(str, _native.bcrypt_hash(password, cost))
    bcrypt_module = importlib.import_module("bcrypt")
    return str(bcrypt_module.hashpw(password, bcrypt_module.gensalt(cost)).decode("ascii"))


def bcrypt_verify(password: bytes, hashed: str) -> bool:
    """Verify a password against a bcrypt hash string."""
    if _native is not None:
        return cast(bool, _native.bcrypt_verify(password, hashed))
    try:
        bcrypt_module = importlib.import_module("bcrypt")
        return bool(bcrypt_module.checkpw(password, hashed.encode("ascii")))
    except Exception:
        return False


def scrypt_derive(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    """Derive a key with scrypt."""
    if _native is not None:
        return cast(bytes, _native.scrypt_derive(password, salt, n, r, p, dklen))
    maxmem = 256 * n * r * p
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=dklen)


def pbkdf2_derive(password: bytes, salt: bytes, iterations: int, algorithm: str, dklen: int) -> bytes:
    """Derive a key with PBKDF2-HMAC (``algorithm`` is ``sha256``/``sha1``)."""
    if _native is not None:
        return cast(bytes, _native.pbkdf2_derive(password, salt, iterations, algorithm, dklen))
    return hashlib.pbkdf2_hmac(algorithm, password, salt, iterations, dklen=dklen)


def pbkdf2_derive_hashlib(password: bytes, salt: bytes, iterations: int, algorithm: str, dklen: int) -> bytes:
    """PBKDF2 via OS OpenSSL (``hashlib.pbkdf2_hmac``) — the FIPS path.

    This intentionally never touches the Rust core so that
    ``PasswordHashPolicy.fips()`` keeps using the FIPS-validated OpenSSL
    module provided by the operating system / Python build.
    """
    return hashlib.pbkdf2_hmac(algorithm, password, salt, iterations, dklen=dklen)
