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
